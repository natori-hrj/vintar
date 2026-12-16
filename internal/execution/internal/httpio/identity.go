package httpio

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/natori-hrj/vintar/internal/httpurl"
)

// ErrBodyRead identifies a failure while reading or decoding a response body
// (e.g., premature EOF, corrupt compression, or unsupported Content-Encoding).
var ErrBodyRead = errors.New("HTTP response body read failed")

// IdentityResponse is the bounded HTTP response returned by IdentityClient.
// It retains only status, content-type values, bounded body bytes, truncation, read counts, and elapsed time.
type IdentityResponse struct {
	Status           int
	ContentType      string
	ContentTypes     []string
	Body             []byte
	Truncated        bool
	AppliedLimit     int64
	DecodedBytesRead int64
	Elapsed          time.Duration
}

// IdentityClient owns one isolated http.Transport connection pool and one
// exact-origin-partitioned standard cookiejar for a single authorization
// identity. It dispatches via Transport.RoundTrip directly so redirects (even
// with malformed Location headers) are never parsed or followed.
type IdentityClient struct {
	transport *http.Transport
	jar       *exactOriginCookieJar
}

// NewIdentityClient creates an isolated HTTP client with no proxy, no redirect
// following, no automatic GET retries, its own connection pool, and its own
// exact-origin cookie jar.
func NewIdentityClient() *IdentityClient {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		Proxy:               nil,
		Protocols:           protocols,
		DisableKeepAlives:   false,
		DisableCompression:  true,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
	}
	return &IdentityClient{
		transport: transport,
		jar:       newExactOriginCookieJar(),
	}
}

// Close releases idle connections held by this identity's private transport.
func (c *IdentityClient) Close() {
	if c == nil || c.transport == nil {
		return
	}
	c.transport.CloseIdleConnections()
}

// ValidHeader reports whether name and value are syntactically valid HTTP
// header fields and name is not Host.
func ValidHeader(name, value string) bool {
	return !strings.EqualFold(name, "Host") && validHeader(name, value)
}

// nonReplayableEmptyBody is an empty io.ReadCloser distinct from http.NoBody.
// Setting Request.Body to this value with GetBody == nil prevents Go's
// http.Transport from automatically replaying a GET request on a closed
// keep-alive connection, guaranteeing at most one wire send per budget unit.
type nonReplayableEmptyBody struct{}

func (nonReplayableEmptyBody) Read([]byte) (int, error) { return 0, io.EOF }
func (nonReplayableEmptyBody) Close() error             { return nil }

// Send dispatches one bounded GET request using this identity's isolated
// transport connection pool and exact-origin cookie jar. Any header name listed
// in suppressDefaults (lowercase) will not be auto-populated by the HTTP layer.
func (c *IdentityClient) Send(
	ctx context.Context,
	req Request,
	timeout time.Duration,
	limit int64,
	suppressDefaults map[string]struct{},
) (res IdentityResponse, err error) {
	if c == nil || c.transport == nil {
		return res, errors.New("HTTP client is closed")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		return res, errors.New("HTTP timeout must be in (0, 60s]")
	}
	if limit < 1 || limit > maxBodyLimit {
		return res, errors.New("HTTP body limit must be between 1 and 1048576 bytes")
	}
	if req.Method != http.MethodGet {
		return res, errors.New("unsupported HTTP method")
	}
	if ctx == nil {
		return res, errors.New("HTTP context is required")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return res, err
	}

	target, origin, err := httpurl.Parse(req.URL)
	if err != nil || target.ForceQuery || target.RawQuery != "" {
		return res, ErrInput
	}
	out, err := http.NewRequestWithContext(ctx, req.Method, target.String(), nonReplayableEmptyBody{})
	if err != nil {
		return res, ErrInput
	}
	// Keep GetBody nil and Body non-nil (not http.NoBody) so http.Transport
	// treats this GET as non-replayable and never retries on EOF.
	out.GetBody = nil
	out.ContentLength = 0

	for _, name := range slices.Sorted(maps.Keys(req.Headers)) {
		value := req.Headers[name]
		if !ValidHeader(name, value) {
			return res, ErrInput
		}
		out.Header.Set(name, value)
	}
	if _, explicit := out.Header["Accept-Encoding"]; !explicit {
		if _, suppressed := suppressDefaults["accept-encoding"]; !suppressed {
			out.Header.Set("Accept-Encoding", "gzip, deflate")
		}
	}
	if _, explicit := out.Header["User-Agent"]; !explicit {
		if _, suppressed := suppressDefaults["user-agent"]; suppressed {
			// Setting a nil slice prevents net/http from injecting its default User-Agent.
			out.Header["User-Agent"] = nil
		}
	}

	for _, cookie := range c.jar.cookies(origin, target) {
		out.AddCookie(cookie)
	}

	start := time.Now()
	defer func() { res.Elapsed = time.Since(start) }()

	// Direct RoundTrip returns redirects verbatim without parsing Location,
	// so malformed Location headers never turn a 3xx into a transport error.
	reply, err := c.transport.RoundTrip(out)
	if err != nil {
		return res, safeError(ctx, "HTTP request failed")
	}
	defer reply.Body.Close()

	if cookies := reply.Cookies(); len(cookies) > 0 {
		c.jar.setCookies(origin, target, cookies)
	}

	res.Status = reply.StatusCode
	ctValues := reply.Header.Values("Content-Type")
	res.ContentTypes = slices.Clone(ctValues)
	res.ContentType = reply.Header.Get("Content-Type")
	if res.Status == http.StatusTooManyRequests {
		res.Truncated = true
		return res, nil
	}
	if (res.Status >= 100 && res.Status <= 199) ||
		res.Status == http.StatusNoContent ||
		res.Status == http.StatusResetContent ||
		res.Status == http.StatusNotModified {
		return res, nil
	}

	body, truncated, err := readBoundedBody(ctx, reply, limit, &res)
	if err != nil {
		return res, err
	}
	res.Body = body
	res.Truncated = truncated
	return res, nil
}

func readBoundedBody(ctx context.Context, reply *http.Response, limit int64, res *IdentityResponse) ([]byte, bool, error) {
	var reader io.Reader = reply.Body
	encodings := strings.Split(strings.Join(reply.Header.Values("Content-Encoding"), ","), ",")
	if len(encodings) > 16 {
		return nil, false, ErrBodyRead
	}
	for i := len(encodings) - 1; i >= 0; i-- {
		var openDecoder func(io.Reader) (io.ReadCloser, error)
		switch strings.ToLower(strings.TrimSpace(encodings[i])) {
		case "", "identity":
			continue
		case "gzip":
			openDecoder = func(r io.Reader) (io.ReadCloser, error) { return newGzipReader(r) }
		case "deflate":
			openDecoder = newDeflateReader
		default:
			return nil, false, ErrBodyRead
		}
		decoded, err := openDecoder(reader)
		if err == io.EOF {
			return nil, false, ctx.Err()
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			return nil, false, ErrBodyRead
		}
		defer decoded.Close()
		reader = decoded
	}
	res.AppliedLimit = limit
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	res.DecodedBytesRead = int64(len(body))
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, ErrBodyRead
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if int64(len(body)) > limit {
		return body[:limit:limit], true, nil
	}
	return bytes.Clone(body), false, nil
}

// exactOriginCookieJar partitions standard net/http/cookiejar.Jar instances by
// exact origin (scheme + lowercase host + effective port), preserving RFC 6265
// Path/Max-Age/Expires/Secure semantics while preventing cross-port and
// cross-origin cookie sharing.
type exactOriginCookieJar struct {
	mu   sync.Mutex
	jars map[httpurl.Origin]*cookiejar.Jar
}

func newExactOriginCookieJar() *exactOriginCookieJar {
	return &exactOriginCookieJar{
		jars: make(map[httpurl.Origin]*cookiejar.Jar),
	}
}

func (j *exactOriginCookieJar) jarFor(origin httpurl.Origin) *cookiejar.Jar {
	jar := j.jars[origin]
	if jar == nil {
		jar, _ = cookiejar.New(nil)
		j.jars[origin] = jar
	}
	return jar
}

func (j *exactOriginCookieJar) setCookies(origin httpurl.Origin, u *url.URL, cookies []*http.Cookie) {
	if u == nil || len(cookies) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.jarFor(origin).SetCookies(u, cookies)
}

func (j *exactOriginCookieJar) cookies(origin httpurl.Origin, u *url.URL) []*http.Cookie {
	if u == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	jar := j.jars[origin]
	if jar == nil {
		return nil
	}
	return jar.Cookies(u)
}

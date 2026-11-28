// Package httpurl validates the syntax shared by inert case URLs, trusted
// origins, and single HTTP requests. It performs no authorization or I/O.
package httpurl

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var errURL = errors.New("invalid HTTP URL")

const pathBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@/%"

// Origin is a lexical comparison key, not evidence of authorization.
type Origin struct {
	Scheme, Host string
	Port         uint16
}

// Parse accepts absolute HTTP(S) URLs with ASCII authority and already escaped
// targets. It preserves path and query bytes; it never cleans a request path.
func Parse(raw string) (*url.URL, Origin, error) {
	if !printable(raw) || strings.ContainsAny(raw, "#\\") {
		return nil, Origin{}, errURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || !printable(u.Host) || u.User != nil ||
		(u.Scheme != "http" && u.Scheme != "https") {
		return nil, Origin{}, errURL
	}
	_, rest, _ := strings.Cut(raw, "://")
	if u.String() != u.Scheme+"://"+rest ||
		(u.Path != "" && !ValidPath(u.EscapedPath())) || !ValidQuery(u.RawQuery) {
		return nil, Origin{}, errURL
	}
	host := strings.ToLower(u.Hostname()) // DNS identity; no IDNA conversion
	authority := host
	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return nil, Origin{}, errURL
		}
		authority = "[" + host + "]"
	} else if addr, err := netip.ParseAddr(host); err != nil || !addr.Is4() {
		if !validDNS(host) {
			return nil, Origin{}, errURL
		}
	}
	port := DefaultPort(u.Scheme)
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 || p[0] == '0' {
			return nil, Origin{}, errURL
		}
		port = uint16(n)
		authority += ":" + p
	}
	if !strings.EqualFold(authority, u.Host) {
		return nil, Origin{}, errURL
	}
	return u, Origin{u.Scheme, host, port}, nil
}

func ParseOrigin(raw string) (Origin, error) {
	u, origin, err := Parse(raw)
	if err != nil || (u.EscapedPath() != "" && u.EscapedPath() != "/") ||
		u.ForceQuery || u.RawQuery != "" {
		return Origin{}, errURL
	}
	return origin, nil
}

func DefaultPort(scheme string) uint16 {
	if scheme == "https" {
		return 443
	}
	return 80
}

func validDNS(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	// Do not treat legacy or malformed numeric addresses as DNS names.
	if strings.Trim(last, "0123456789") == "" ||
		strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// ValidPath accepts a byte-preserved absolute path. Disallow authority-like
// prefixes, controls, backslashes and dot segments even after one unescape.
func ValidPath(raw string) bool {
	if !strings.HasPrefix(raw, "/") || strings.Trim(raw, pathBytes) != "" {
		return false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.HasPrefix(decoded, "//") || strings.Contains(decoded, "\\") || hasControl(decoded) {
		return false
	}
	for segment := range strings.SplitSeq(decoded, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	u := url.URL{Path: decoded, RawPath: raw}
	return u.EscapedPath() == raw
}

func ValidQuery(raw string) bool {
	if strings.Trim(raw, pathBytes+"?") != "" {
		return false
	}
	decoded, err := url.QueryUnescape(raw)
	return err == nil && !hasControl(decoded)
}

func printable(s string) bool {
	for i := range len(s) {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	for i := range len(s) {
		if s[i] < ' ' || s[i] == 0x7f {
			return true
		}
	}
	return false
}

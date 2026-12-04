package execution_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
)

type capturedRequest struct {
	Path          string
	RemoteAddr    string
	Authorization string
	TenantKey     string
	Cookie        string
	ReceivedAt    time.Time
}

func buildMultiIdentityCaseAndPolicy(t *testing.T, origin string, maxRequests int, rps float64, timeoutSec float64, maxRespSize int64) (authorization.Case, *execution.AuthorizationPolicy) {
	t.Helper()
	caseTOML := fmt.Sprintf(`
version = 1
id = "multi-identity-isolation"
type = "authorization.access"
category = "tenant_isolation"
environment_class = "ci-isolated"

[[identities]]
id = "tenant-a"
label = "tenant-a"
authentication = "required"

[[identities]]
id = "tenant-b"
label = "tenant-b"
authentication = "required"

[[identities]]
id = "public-user"
label = "public-user"
authentication = "none"

[[operations]]
id = "tenant-a-session"
identity_id = "tenant-a"
resource_id = "session-a"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "%s/session"
allowed_origin = "%s"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true

[[operations]]
id = "tenant-a-doc"
identity_id = "tenant-a"
resource_id = "doc-a"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "%s/documents/a"
allowed_origin = "%s"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true

[[operations]]
id = "tenant-b-doc"
identity_id = "tenant-b"
resource_id = "doc-b"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "%s/documents/b"
allowed_origin = "%s"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true

[[operations]]
id = "public-health"
identity_id = "public-user"
resource_id = "health"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "%s/health"
allowed_origin = "%s"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true
`, origin, origin, origin, origin, origin, origin, origin, origin)

	c := mustParseAuthzCase(t, caseTOML)
	policyDoc := map[string]any{
		"schema_version": 1,
		"policy_type":    "authorization_execution",
		"identities": []any{
			map[string]any{
				"identity_id":     "tenant-a",
				"authentication":  "required",
				"credential_kind": "bearer",
				"env_var":         "VINTAR_TEST_TENANT_A_BEARER",
				"header_name":     "Authorization",
			},
			map[string]any{
				"identity_id":     "tenant-b",
				"authentication":  "required",
				"credential_kind": "api_key_header",
				"env_var":         "VINTAR_TEST_TENANT_B_KEY",
				"header_name":     "X-Tenant-Key",
			},
			map[string]any{
				"identity_id":    "public-user",
				"authentication": "none",
			},
		},
		"approvals": []any{
			map[string]any{
				"case_id":           c.ID(),
				"case_sha256":       c.SHA256(),
				"origin":            origin,
				"environment_class": c.EnvironmentClass(),
				"operations": []any{
					map[string]any{"operation_id": "tenant-a-session", "identity_id": "tenant-a", "method": "GET", "path": "/session", "expected": "allow"},
					map[string]any{"operation_id": "tenant-a-doc", "identity_id": "tenant-a", "method": "GET", "path": "/documents/a", "expected": "allow"},
					map[string]any{"operation_id": "tenant-b-doc", "identity_id": "tenant-b", "method": "GET", "path": "/documents/b", "expected": "allow"},
					map[string]any{"operation_id": "public-health", "identity_id": "public-user", "method": "GET", "path": "/health", "expected": "allow"},
				},
			},
		},
		"limits": map[string]any{
			"max_requests":            maxRequests,
			"max_requests_per_second": rps,
			"max_timeout_seconds":     timeoutSec,
			"max_response_size":       maxRespSize,
		},
	}
	raw, err := json.Marshal(policyDoc)
	if err != nil {
		t.Fatalf("json.Marshal policy: %v", err)
	}
	p, err := execution.ParseAuthorizationPolicy(raw)
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}
	return c, p
}

func TestAuthorizationExecutionIsolatesCookiesConnectionsAndCredentials(t *testing.T) {
	var mu sync.Mutex
	var captured []capturedRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		captured = append(captured, capturedRequest{
			Path:          r.URL.Path,
			RemoteAddr:    r.RemoteAddr,
			Authorization: r.Header.Get("Authorization"),
			TenantKey:     r.Header.Get("X-Tenant-Key"),
			Cookie:        r.Header.Get("Cookie"),
			ReceivedAt:    time.Now(),
		})
		mu.Unlock()

		if r.URL.Path == "/session" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "tenant-a-cookie-canary"})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"body_canary":"secret-response-payload"}`))
	}))
	defer srv.Close()

	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 65536)
	const bearerCanary = "bearer-secret-canary-a"
	const apiKeyCanary = "apikey-secret-canary-b"

	lookup := func(name string) (string, bool) {
		switch name {
		case "VINTAR_TEST_TENANT_A_BEARER":
			return bearerCanary, true
		case "VINTAR_TEST_TENANT_B_KEY":
			return apiKeyCanary, true
		default:
			return "", false
		}
	}

	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), lookup)
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	ctxA, err := exec.Identity("tenant-a")
	if err != nil {
		t.Fatalf("Identity(tenant-a): %v", err)
	}
	ctxB, err := exec.Identity("tenant-b")
	if err != nil {
		t.Fatalf("Identity(tenant-b): %v", err)
	}
	ctxPub, err := exec.Identity("public-user")
	if err != nil {
		t.Fatalf("Identity(public-user): %v", err)
	}

	// 1. tenant-a sets cookie on /session, then hits /documents/a.
	resA1, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/session"})
	if err != nil {
		t.Fatalf("tenant-a /session: %v", err)
	}
	if resA1.Status != http.StatusOK || resA1.ContentType != "application/json" {
		t.Fatalf("unexpected resA1: status=%d ct=%q", resA1.Status, resA1.ContentType)
	}

	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/documents/a"}); err != nil {
		t.Fatalf("tenant-a /documents/a: %v", err)
	}

	// 2. tenant-b hits /documents/b: must NOT receive tenant-a's cookie, bearer token, or TCP connection.
	if _, err := ctxB.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/documents/b"}); err != nil {
		t.Fatalf("tenant-b /documents/b: %v", err)
	}

	// 3. public-user hits /health: must NOT receive any credential header, cookie, or other identity's connection.
	if _, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"}); err != nil {
		t.Fatalf("public-user /health: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 4 {
		t.Fatalf("captured %d requests; want 4", len(captured))
	}
	reqA1, reqA2, reqB, reqPub := captured[0], captured[1], captured[2], captured[3]

	// Cookie isolation: tenant-a receives its own cookie on request 2; tenant-b and public-user receive none.
	if !strings.Contains(reqA2.Cookie, "sid=tenant-a-cookie-canary") {
		t.Fatalf("tenant-a second request missing its own cookie: %q", reqA2.Cookie)
	}
	if reqB.Cookie != "" {
		t.Fatalf("tenant-b leaked cookie: %q", reqB.Cookie)
	}
	if reqPub.Cookie != "" {
		t.Fatalf("public-user leaked cookie: %q", reqPub.Cookie)
	}

	// Connection pool isolation: tenant-a reuses its own connection, while tenant-b and public-user use distinct connections.
	if reqA1.RemoteAddr != reqA2.RemoteAddr {
		t.Fatalf("tenant-a did not reuse its own keep-alive connection: %q vs %q", reqA1.RemoteAddr, reqA2.RemoteAddr)
	}
	if reqB.RemoteAddr == reqA1.RemoteAddr {
		t.Fatalf("tenant-b reused tenant-a's TCP connection: %q", reqB.RemoteAddr)
	}
	if reqPub.RemoteAddr == reqA1.RemoteAddr || reqPub.RemoteAddr == reqB.RemoteAddr {
		t.Fatalf("public-user reused another identity's TCP connection: %q", reqPub.RemoteAddr)
	}

	// Credential isolation: each identity sends only its own credential; public-user sends none.
	if reqA1.Authorization != "Bearer "+bearerCanary || reqA1.TenantKey != "" {
		t.Fatalf("tenant-a headers unexpected: auth=%q key=%q", reqA1.Authorization, reqA1.TenantKey)
	}
	if reqB.Authorization != "" || reqB.TenantKey != apiKeyCanary {
		t.Fatalf("tenant-b headers unexpected: auth=%q key=%q", reqB.Authorization, reqB.TenantKey)
	}
	if reqPub.Authorization != "" || reqPub.TenantKey != "" {
		t.Fatalf("public-user sent credential headers: auth=%q key=%q", reqPub.Authorization, reqPub.TenantKey)
	}

	// Formatting redaction for execution, identity context, and response.
	canaries := []string{bearerCanary, apiKeyCanary, "secret-response-payload", srv.URL}
	for _, v := range []any{exec, *exec, ctxA, *ctxA, resA1} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			out := fmt.Sprintf(verb, v)
			for _, canary := range canaries {
				if strings.Contains(out, canary) {
					t.Fatalf("fmt.Sprintf(%q, %T) leaked canary %q: %s", verb, v, canary, out)
				}
			}
		}
	}
}

func TestAuthorizationExecutionSharedBudgetRateAndDeadline(t *testing.T) {
	t.Run("shared budget across identities", func(t *testing.T) {
		var count atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		// Case has 4 operations; max_requests = 4 is the minimum allowed by preflight,
		// so send 4 across identities and verify the 5th fails with server count == 4.
		c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 4, 10.0, 5.0, 4096)
		exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
			return "tok", true
		})
		if err != nil {
			t.Fatalf("NewAuthorizationExecution: %v", err)
		}
		defer exec.Close()

		ctxA, _ := exec.Identity("tenant-a")
		ctxB, _ := exec.Identity("tenant-b")
		ctxPub, _ := exec.Identity("public-user")

		for _, call := range []struct {
			ic   *execution.AuthorizationIdentityContext
			path string
		}{
			{ctxA, "/session"},
			{ctxA, "/documents/a"},
			{ctxB, "/documents/b"},
			{ctxPub, "/health"},
		} {
			if _, err := call.ic.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + call.path}); err != nil {
				t.Fatalf("within-budget send %s: %v", call.path, err)
			}
		}
		if _, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"}); err == nil {
			t.Fatal("5th request unexpectedly succeeded after shared budget was exhausted")
		}
		if got := count.Load(); got != 4 {
			t.Fatalf("server received %d requests; want 4", got)
		}
	})

	t.Run("shared rate limit across identities", func(t *testing.T) {
		var mu sync.Mutex
		var times []time.Time
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			times = append(times, time.Now())
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		// 5 req/s => 200ms minimum spacing across identities.
		c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 5.0, 5.0, 4096)
		exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
			return "tok", true
		})
		if err != nil {
			t.Fatalf("NewAuthorizationExecution: %v", err)
		}
		defer exec.Close()

		ctxA, _ := exec.Identity("tenant-a")
		ctxPub, _ := exec.Identity("public-user")

		if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/session"}); err != nil {
			t.Fatalf("send 1: %v", err)
		}
		if _, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"}); err != nil {
			t.Fatalf("send 2: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(times) != 2 {
			t.Fatalf("recorded %d timestamps; want 2", len(times))
		}
		if gap := times[1].Sub(times[0]); gap < 180*time.Millisecond {
			t.Fatalf("cross-identity gap = %v; want >= 180ms at 5 req/s", gap)
		}
	})

	t.Run("shared deadline across identities", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(140 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 4096)
		exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
			return "tok", true
		}, execution.AuthorizationClientOptions{
			Deadline: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewAuthorizationExecution: %v", err)
		}
		defer exec.Close()

		ctxA, _ := exec.Identity("tenant-a")
		ctxPub, _ := exec.Identity("public-user")

		if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/session"}); err != nil {
			t.Fatalf("first send should fit inside 200ms deadline: %v", err)
		}
		_, err = ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"})
		if !errors.Is(err, execution.ErrBatchDeadline) {
			t.Fatalf("second send err = %v; want ErrBatchDeadline", err)
		}
	})
}

func TestAuthorizationExecutionBlocksRedirectsCrossOriginProxiesAndOversizedBodies(t *testing.T) {
	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()
	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/session":
			w.Header().Set("Location", redirectTarget.URL+"/leaked")
			w.WriteHeader(http.StatusFound)
		case "/documents/a":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("x", 128)))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer target.Close()

	// max_response_size = 32 bytes.
	c, p := buildMultiIdentityCaseAndPolicy(t, target.URL, 10, 10.0, 5.0, 32)
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	ctxA, _ := exec.Identity("tenant-a")

	// 1. Redirect is returned as 302 without following Location.
	res, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: target.URL + "/session"})
	if err != nil {
		t.Fatalf("redirect response send: %v", err)
	}
	if res.Status != http.StatusFound {
		t.Fatalf("status = %d; want 302", res.Status)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests; want 0", redirectTargetHits.Load())
	}

	// 2. Bounded response read truncates at max_response_size (32 bytes).
	res, err = ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: target.URL + "/documents/a"})
	if err != nil {
		t.Fatalf("bounded body send: %v", err)
	}
	if !res.Truncated || len(res.Body) != 32 {
		t.Fatalf("bounded body = (len=%d, truncated=%v); want (32, true)", len(res.Body), res.Truncated)
	}

	// 3. Cross-origin and unapproved path/method sends are rejected before network I/O.
	for _, bad := range []execution.AuthorizationRequest{
		{Method: authorization.MethodGET, URL: redirectTarget.URL + "/session"},
		{Method: authorization.MethodGET, URL: target.URL + "/documents/b"},
		{Method: authorization.MethodGET, URL: target.URL + "/documents/a?extra=1"},
		{Method: authorization.Method("POST"), URL: target.URL + "/documents/a"},
	} {
		_, err := ctxA.Send(t.Context(), bad)
		assertAuthzCode(t, err, execution.AuthzCodeOperationUnapproved, redirectTarget.URL)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("cross-origin server received %d requests; want 0", redirectTargetHits.Load())
	}

	// 4. Proxy environment variables are completely ignored.
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy server received %d requests; want 0", proxyHits.Load())
	}
}

func TestAuthorizationExecutionRejectsHeaderCollisionsInDefaultsAndRequests(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 4096)

	// 1. Client default headers colliding with run-wide reserved headers fail BEFORE credential lookup.
	for _, badDefaults := range []map[string]string{
		{"Authorization": "Bearer forged"},
		{"Proxy-Authorization": "Basic Zm9yZ2Vk"},
		{"Host": "127.0.0.1"},
		{"Cookie": "sid=forged"},
		{"x-tenant-key": "forged-other-identity-header"},
		{"X-Trace": "1", "x-trace": "2"},
	} {
		lookupCalls := 0
		_, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
			lookupCalls++
			return "tok", true
		}, execution.AuthorizationClientOptions{DefaultHeaders: badDefaults})
		assertAuthzCode(t, err, execution.AuthzCodeAuthCollision, "forged")
		if lookupCalls != 0 {
			t.Fatalf("lookupCalls = %d on colliding default headers; want 0", lookupCalls)
		}
	}

	// 2. Final request headers colliding with run-wide reserved headers or defaults fail BEFORE network send.
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	}, execution.AuthorizationClientOptions{
		DefaultHeaders: map[string]string{"X-Client-Default": "ok"},
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution valid defaults: %v", err)
	}
	defer exec.Close()

	ctxPub, _ := exec.Identity("public-user")
	for _, badReqHeaders := range []map[string]string{
		{"Authorization": "Bearer forged"},
		{"Proxy-Authorization": "Basic Zm9yZ2Vk"},
		{"Host": "127.0.0.1"},
		{"Cookie": "sid=forged"},
		{"X-Tenant-Key": "forged-provider-header"},
		{"x-client-default": "duplicate-default"},
	} {
		_, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{
			Method:  authorization.MethodGET,
			URL:     srv.URL + "/health",
			Headers: badReqHeaders,
		})
		assertAuthzCode(t, err, execution.AuthzCodeAuthCollision, "forged")
	}
	if hits.Load() != 0 {
		t.Fatalf("server received %d requests despite header collisions; want 0", hits.Load())
	}

	// 3. Closed execution rejects further lookups and sends.
	exec.Close()
	_, err = exec.Identity("public-user")
	assertAuthzCode(t, err, execution.AuthzCodeExecutionClosed)
	_, err = ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"})
	assertAuthzCode(t, err, execution.AuthzCodeExecutionClosed)
}

func TestAuthorizationExecutionDoesNotReplayGETOnClosedKeepAlive(t *testing.T) {
	var docHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/session" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/documents/a" {
			docHits.Add(1)
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 4096)
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	ctxA, _ := exec.Identity("tenant-a")
	// Establish a reusable keep-alive connection.
	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/session"}); err != nil {
		t.Fatalf("initial /session: %v", err)
	}
	// Server receives /documents/a on the reused connection and immediately closes without a response.
	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/documents/a"}); err == nil {
		t.Fatal("expected error when server closed connection without response")
	}
	if got := docHits.Load(); got != 1 {
		t.Fatalf("server received /documents/a %d times; want 1 (no automatic GET replay)", got)
	}
}

func TestAuthorizationExecutionHonorsCookiePathAndMaxAge(t *testing.T) {
	var mu sync.Mutex
	var docCookies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/session":
			http.SetCookie(w, &http.Cookie{Name: "scoped", Value: "session-only", Path: "/session"})
			http.SetCookie(w, &http.Cookie{Name: "ephemeral", Value: "short", Path: "/", MaxAge: 1})
			w.WriteHeader(http.StatusOK)
		case "/documents/a":
			mu.Lock()
			docCookies = append(docCookies, r.Header.Get("Cookie"))
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 4096)
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	ctxA, _ := exec.Identity("tenant-a")
	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/session"}); err != nil {
		t.Fatalf("/session: %v", err)
	}
	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/documents/a"}); err != nil {
		t.Fatalf("first /documents/a: %v", err)
	}

	// Wait for Max-Age=1 cookie to expire.
	time.Sleep(1100 * time.Millisecond)

	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/documents/a"}); err != nil {
		t.Fatalf("second /documents/a: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(docCookies) != 2 {
		t.Fatalf("recorded %d /documents/a requests; want 2", len(docCookies))
	}
	if strings.Contains(docCookies[0], "scoped=") {
		t.Fatalf("Path=/session cookie leaked to /documents/a: %q", docCookies[0])
	}
	if !strings.Contains(docCookies[0], "ephemeral=short") {
		t.Fatalf("valid Path=/ cookie was not sent before expiry: %q", docCookies[0])
	}
	if strings.Contains(docCookies[1], "ephemeral=") {
		t.Fatalf("expired Max-Age=1 cookie was still sent: %q", docCookies[1])
	}
}

func TestAuthorizationExecutionSuppressesAutoHeadersWhenReservedByProvider(t *testing.T) {
	for _, reservedHeader := range []string{"Accept-Encoding", "User-Agent"} {
		t.Run(reservedHeader, func(t *testing.T) {
			var mu sync.Mutex
			var seenHeaders []http.Header
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seenHeaders = append(seenHeaders, r.Header.Clone())
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			c, _ := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 4096)
			policyDoc := map[string]any{
				"schema_version": 1,
				"policy_type":    "authorization_execution",
				"identities": []any{
					map[string]any{
						"identity_id":     "tenant-a",
						"authentication":  "required",
						"credential_kind": "bearer",
						"env_var":         "VINTAR_TEST_TENANT_A_BEARER",
						"header_name":     "Authorization",
					},
					map[string]any{
						"identity_id":     "tenant-b",
						"authentication":  "required",
						"credential_kind": "api_key_header",
						"env_var":         "VINTAR_TEST_TENANT_B_KEY",
						"header_name":     reservedHeader,
					},
					map[string]any{
						"identity_id":    "public-user",
						"authentication": "none",
					},
				},
				"approvals": []any{
					map[string]any{
						"case_id":           c.ID(),
						"case_sha256":       c.SHA256(),
						"origin":            srv.URL,
						"environment_class": c.EnvironmentClass(),
						"operations": []any{
							map[string]any{"operation_id": "tenant-a-session", "identity_id": "tenant-a", "method": "GET", "path": "/session", "expected": "allow"},
							map[string]any{"operation_id": "tenant-a-doc", "identity_id": "tenant-a", "method": "GET", "path": "/documents/a", "expected": "allow"},
							map[string]any{"operation_id": "tenant-b-doc", "identity_id": "tenant-b", "method": "GET", "path": "/documents/b", "expected": "allow"},
							map[string]any{"operation_id": "public-health", "identity_id": "public-user", "method": "GET", "path": "/health", "expected": "allow"},
						},
					},
				},
				"limits": map[string]any{
					"max_requests":            10,
					"max_requests_per_second": 10.0,
					"max_timeout_seconds":     5.0,
					"max_response_size":       4096,
				},
			}
			raw, _ := json.Marshal(policyDoc)
			p, err := execution.ParseAuthorizationPolicy(raw)
			if err != nil {
				t.Fatalf("ParseAuthorizationPolicy: %v", err)
			}

			exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
				return "provider-secret-val", true
			})
			if err != nil {
				t.Fatalf("NewAuthorizationExecution: %v", err)
			}
			defer exec.Close()

			ctxPub, _ := exec.Identity("public-user")
			if _, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"}); err != nil {
				t.Fatalf("public-user /health: %v", err)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(seenHeaders) != 1 {
				t.Fatalf("seen %d requests; want 1", len(seenHeaders))
			}
			if vals := seenHeaders[0].Values(reservedHeader); len(vals) != 0 {
				t.Fatalf("HTTP layer auto-populated reserved provider header %q on unauthenticated request: %v", reservedHeader, vals)
			}
		})
	}
}

func TestAuthorizationExecutionHandlesMalformedRedirectLocationWithoutStopping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/session" {
			w.Header().Set("Location", "http://[::1:malformed")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 4096)
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	ctxA, _ := exec.Identity("tenant-a")
	ctxPub, _ := exec.Identity("public-user")

	res, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/session"})
	if err != nil {
		t.Fatalf("malformed Location redirect should return 302, got err: %v", err)
	}
	if res.Status != http.StatusFound {
		t.Fatalf("status = %d; want 302", res.Status)
	}

	// Subsequent identity send must continue unaffected.
	resPub, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"})
	if err != nil {
		t.Fatalf("subsequent public-user send failed after malformed redirect: %v", err)
	}
	if resPub.Status != http.StatusOK {
		t.Fatalf("public-user status = %d; want 200", resPub.Status)
	}
}

func TestAuthorizationExecutionValidatesOptionsAndGovernorBeforeLookup(t *testing.T) {
	c, p := buildMultiIdentityCaseAndPolicy(t, "http://127.0.0.1:8080", 10, 10.0, 5.0, 4096)

	for _, tc := range []struct {
		name string
		opt  execution.AuthorizationClientOptions
	}{
		{
			name: "deadline below 100ms governor minimum",
			opt:  execution.AuthorizationClientOptions{Deadline: 50 * time.Millisecond},
		},
		{
			name: "negative deadline",
			opt:  execution.AuthorizationClientOptions{Deadline: -1 * time.Second},
		},
		{
			name: "invalid default header name",
			opt:  execution.AuthorizationClientOptions{DefaultHeaders: map[string]string{"Bad Header": "ok"}},
		},
		{
			name: "invalid default header value with CRLF",
			opt:  execution.AuthorizationClientOptions{DefaultHeaders: map[string]string{"X-Test": "ok\r\nInjected: 1"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookupCalls := 0
			_, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
				lookupCalls++
				return "secret-canary", true
			}, tc.opt)
			assertAuthzCode(t, err, execution.AuthzCodeAuthConfigInvalid, "secret-canary")
			if lookupCalls != 0 {
				t.Fatalf("lookupCalls = %d on invalid execution config; want 0", lookupCalls)
			}
		})
	}
}

func TestAuthorizationExecutionCloseCancelsWaitingSend(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 1 req/s => 1s pacing gap between requests.
	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 1.0, 5.0, 4096)
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	ctxA, _ := exec.Identity("tenant-a")
	ctxPub, _ := exec.Identity("public-user")

	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/session"}); err != nil {
		t.Fatalf("first send: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, sendErr := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"})
		errCh <- sendErr
	}()

	// Give the second Send time to enter the governor rate-limit wait, then Close().
	time.Sleep(80 * time.Millisecond)
	closeStart := time.Now()
	exec.Close()

	err = <-errCh
	assertAuthzCode(t, err, execution.AuthzCodeExecutionClosed)
	if elapsed := time.Since(closeStart); elapsed > 400*time.Millisecond {
		t.Fatalf("waiting Send took %v to abort after Close(); expected prompt cancellation", elapsed)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("server received %d requests after Close(); want 1", got)
	}
}

func TestAuthorizationExecutionPlanMutationDoesNotAffectExecution(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 4096)
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	// Overwriting the returned plan must not affect the execution's internal plan.
	returned := exec.Plan()
	*returned = execution.AuthorizationPreflightPlan{}

	ctxPub, _ := exec.Identity("public-user")
	_, err = ctxPub.Send(t.Context(), execution.AuthorizationRequest{
		Method:  authorization.MethodGET,
		URL:     srv.URL + "/health",
		Headers: map[string]string{"Authorization": "Bearer forged"},
	})
	assertAuthzCode(t, err, execution.AuthzCodeAuthCollision, "forged")
	if hits.Load() != 0 {
		t.Fatalf("server received %d requests despite reserved header after Plan() mutation; want 0", hits.Load())
	}

	if _, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"}); err != nil {
		t.Fatalf("valid send after Plan() mutation failed: %v", err)
	}

	// Overwriting the returned Identity() context must not corrupt the execution registry.
	*ctxPub = execution.AuthorizationIdentityContext{}
	freshPub, err := exec.Identity("public-user")
	if err != nil {
		t.Fatalf("Identity(public-user) after mutation: %v", err)
	}
	if freshPub.IdentityID() != "public-user" {
		t.Fatalf("freshPub.IdentityID() = %q; want public-user", freshPub.IdentityID())
	}
	if _, err := freshPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"}); err != nil {
		t.Fatalf("send on fresh Identity() after mutation failed: %v", err)
	}
}

func TestAuthorizationExecutionRejectsUnsupportedContentEncoding(t *testing.T) {
	// 204 No Content, 205 Reset Content, and 304 Not Modified carry no body and
	// must succeed even with Content-Encoding: br without stopping subsequent sends.
	for _, status := range []int{http.StatusNoContent, http.StatusResetContent, http.StatusNotModified} {
		t.Run(fmt.Sprintf("bodyless_%d", status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/documents/a" {
					w.Header().Set("Content-Encoding", "br")
					w.WriteHeader(status)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 64)
			exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
				return "tok", true
			})
			if err != nil {
				t.Fatalf("NewAuthorizationExecution: %v", err)
			}
			defer exec.Close()

			ctxA, _ := exec.Identity("tenant-a")
			ctxPub, _ := exec.Identity("public-user")

			res, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/documents/a"})
			if err != nil {
				t.Fatalf("bodyless %d with Content-Encoding: br failed: %v", status, err)
			}
			if res.Status != status || len(res.Body) != 0 || res.Truncated {
				t.Fatalf("unexpected response for %d: status=%d len=%d truncated=%v", status, res.Status, len(res.Body), res.Truncated)
			}
			resPub, err := ctxPub.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/health"})
			if err != nil || resPub.Status != http.StatusOK {
				t.Fatalf("subsequent identity send after %d failed: status=%d err=%v", status, resPub.Status, err)
			}
		})
	}

	// Responses with a body must still reject unsupported Content-Encoding: br.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("compressed-bytes-not-plain-json"))
	}))
	defer srv.Close()

	c, p := buildMultiIdentityCaseAndPolicy(t, srv.URL, 10, 10.0, 5.0, 64)
	exec, err := execution.NewAuthorizationExecution(c, p, time.Now().UTC(), func(string) (string, bool) {
		return "tok", true
	})
	if err != nil {
		t.Fatalf("NewAuthorizationExecution: %v", err)
	}
	defer exec.Close()

	ctxA, _ := exec.Identity("tenant-a")
	if _, err := ctxA.Send(t.Context(), execution.AuthorizationRequest{Method: authorization.MethodGET, URL: srv.URL + "/documents/a"}); err == nil {
		t.Fatal("expected error for unsupported Content-Encoding: br, got nil")
	}
}

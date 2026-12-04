package execution_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
)

func buildRunnerCaseAndPolicy(t *testing.T, origin string, maxRespSize int64, timeoutSec float64) (authorization.Case, *execution.AuthorizationPolicy) {
	return buildRunnerCaseAndPolicyWithRate(t, origin, maxRespSize, timeoutSec, 10.0)
}

func buildRunnerCaseAndPolicyWithRate(t *testing.T, origin string, maxRespSize int64, timeoutSec float64, rate float64) (authorization.Case, *execution.AuthorizationPolicy) {
	t.Helper()
	// Deliberately list tenant-a-deny BEFORE tenant-a-control in TOML to prove
	// the runner sorts positive controls ahead of deny cells per identity.
	caseTOML := fmt.Sprintf(`
version = 1
id = "tenant-document-read"
type = "authorization.access"
category = "tenant_isolation"
environment_class = "ci-isolated"

[[identities]]
id = "tenant-a"
label = "tenant-a"
authentication = "required"

[[identities]]
id = "public-user"
label = "public-user"
authentication = "none"

[[operations]]
id = "tenant-a-deny"
identity_id = "tenant-a"
resource_id = "other-document"
control = "negative"
expected = "deny"
[operations.request]
method = "GET"
url = "%s/documents/other"
allowed_origin = "%s"
[operations.assertions]
status_codes = [403, 404]
media_type = "application/json"
required_json_pointers = []
forbidden_json_pointers = ["/document"]
allow_empty_body = false

[[operations]]
id = "tenant-a-allow-extra"
identity_id = "tenant-a"
resource_id = "extra-document"
control = "negative"
expected = "allow"
[operations.request]
method = "GET"
url = "%s/documents/extra"
allowed_origin = "%s"
[operations.assertions]
status_codes = [200]
media_type = "application/json"
required_json_pointers = ["/document"]
forbidden_json_pointers = []
allow_empty_body = false

[[operations]]
id = "tenant-a-control"
identity_id = "tenant-a"
resource_id = "own-document"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "%s/documents/own"
allowed_origin = "%s"
[operations.assertions]
status_codes = [200]
media_type = "application/json"
required_json_pointers = ["/document"]
forbidden_json_pointers = []
allow_empty_body = false

[[operations]]
id = "public-control"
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
				"env_var":         "VINTAR_RUNNER_TOKEN_A",
				"header_name":     "Authorization",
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
					map[string]any{"operation_id": "tenant-a-deny", "identity_id": "tenant-a", "method": "GET", "path": "/documents/other", "expected": "deny"},
					map[string]any{"operation_id": "tenant-a-allow-extra", "identity_id": "tenant-a", "method": "GET", "path": "/documents/extra", "expected": "allow"},
					map[string]any{"operation_id": "tenant-a-control", "identity_id": "tenant-a", "method": "GET", "path": "/documents/own", "expected": "allow"},
					map[string]any{"operation_id": "public-control", "identity_id": "public-user", "method": "GET", "path": "/health", "expected": "allow"},
				},
			},
		},
		"limits": map[string]any{
			"max_requests":            10,
			"max_requests_per_second": rate,
			"max_timeout_seconds":     timeoutSec,
			"max_response_size":       maxRespSize,
		},
	}
	raw, err := json.Marshal(policyDoc)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	p, err := execution.ParseAuthorizationPolicy(raw)
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}
	return c, p
}

func resultsByOpID(res authorization.RunResult) map[string]authorization.OperationResult {
	out := make(map[string]authorization.OperationResult, len(res.Operations()))
	for _, op := range res.Operations() {
		out[op.OperationID()] = op
	}
	return out
}

func TestRunAuthorizationCaseConformsAndOrdersPositiveControlsFirst(t *testing.T) {
	var mu sync.Mutex
	var paths []string

	const bodyCanary = "body-secret-canary-999"
	const tokenCanary = "bearer-secret-canary-888"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/documents/own", "/documents/extra":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"document":{"secret":%q}}`, bodyCanary)
		case "/documents/other":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		}
	}))
	defer srv.Close()

	c, p := buildRunnerCaseAndPolicy(t, srv.URL, 4096, 5.0)
	res, err := execution.RunAuthorizationCase(t.Context(), c, p, time.Now().UTC(), func(string) (string, bool) {
		return tokenCanary, true
	})
	if err != nil {
		t.Fatalf("RunAuthorizationCase: %v", err)
	}

	if res.RequestsUsed() != 4 {
		t.Fatalf("RequestsUsed = %d; want 4", res.RequestsUsed())
	}
	mu.Lock()
	gotPaths := append([]string(nil), paths...)
	mu.Unlock()
	// public-user sorts before tenant-a; within tenant-a, positive control (/documents/own)
	// must execute before /documents/extra and /documents/other.
	wantOrder := []string{"/health", "/documents/own", "/documents/extra", "/documents/other"}
	if strings.Join(gotPaths, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("request order = %v; want %v", gotPaths, wantOrder)
	}

	byID := resultsByOpID(res)
	if byID["public-control"].Verdict() != authorization.VerdictConforms || byID["public-control"].Reason() != authorization.ReasonDeclaredAllowObservedSuccess {
		t.Fatalf("public-control unexpected: %v/%v", byID["public-control"].Verdict(), byID["public-control"].Reason())
	}
	if byID["tenant-a-control"].Verdict() != authorization.VerdictConforms {
		t.Fatalf("tenant-a-control unexpected: %v/%v", byID["tenant-a-control"].Verdict(), byID["tenant-a-control"].Reason())
	}
	if byID["tenant-a-deny"].Verdict() != authorization.VerdictConforms || byID["tenant-a-deny"].Reason() != authorization.ReasonDeclaredDenyObservedDenial {
		t.Fatalf("tenant-a-deny unexpected: %v/%v", byID["tenant-a-deny"].Verdict(), byID["tenant-a-deny"].Reason())
	}

	// Ensure no canary leaks into RunResult or OperationResult formatting.
	for _, canary := range []string{bodyCanary, tokenCanary, srv.URL} {
		if strings.Contains(fmt.Sprintf("%#v", res), canary) {
			t.Fatalf("RunResult leaked canary %q", canary)
		}
		for _, op := range res.Operations() {
			if strings.Contains(fmt.Sprintf("%#v", op), canary) {
				t.Fatalf("OperationResult leaked canary %q", canary)
			}
		}
	}
}

func TestRunAuthorizationCaseFailedPositiveControlSkipsDenyAndGatesAllow(t *testing.T) {
	var mu sync.Mutex
	var paths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/documents/own":
			// Positive control fails with 401.
			w.WriteHeader(http.StatusUnauthorized)
		case "/documents/extra":
			// Allow cell still runs; when it fails assertions, it stays inconclusive (positive_control_failed).
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"denied"}`))
		case "/documents/other":
			t.Errorf("deny cell /documents/other must never be sent after positive control failure")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	c, p := buildRunnerCaseAndPolicy(t, srv.URL, 4096, 5.0)
	res, err := execution.RunAuthorizationCase(t.Context(), c, p, time.Now().UTC(), func(string) (string, bool) {
		return "expired-token", true
	})
	if err != nil {
		t.Fatalf("RunAuthorizationCase: %v", err)
	}

	// Only 3 requests sent (/health, /documents/own, /documents/extra); /documents/other skipped!
	if res.RequestsUsed() != 3 {
		t.Fatalf("RequestsUsed = %d; want 3 (deny cell skipped)", res.RequestsUsed())
	}
	mu.Lock()
	for _, path := range paths {
		if path == "/documents/other" {
			t.Fatal("skipped deny cell was sent to server")
		}
	}
	mu.Unlock()

	byID := resultsByOpID(res)
	if byID["public-control"].Verdict() != authorization.VerdictConforms {
		t.Fatalf("public-control should still conform: %v/%v", byID["public-control"].Verdict(), byID["public-control"].Reason())
	}
	for _, opID := range []string{"tenant-a-control", "tenant-a-allow-extra", "tenant-a-deny"} {
		op := byID[opID]
		if op.Verdict() != authorization.VerdictInconclusive || op.Reason() != authorization.ReasonPositiveControlFailed {
			t.Fatalf("%s = (%v, %v); want (inconclusive, positive_control_failed)", opID, op.Verdict(), op.Reason())
		}
	}
}

func TestRunAuthorizationCaseViolationsAndInconclusiveScenarios(t *testing.T) {
	scenarios := []struct {
		name        string
		maxRespSize int64
		timeoutSec  float64
		denyHandler func(w http.ResponseWriter, r *http.Request)
		wantVerdict authorization.Verdict
		wantReason  authorization.Reason
	}{
		{
			name:        "IDOR violation: deny returns 200",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"document":{"owner":"tenant-b"}}`))
			},
			wantVerdict: authorization.VerdictViolation,
			wantReason:  authorization.ReasonDeclaredDenyObservedSuccess,
		},
		{
			name:        "BOLA violation: deny 403 still leaks protected marker",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden","document":{"owner":"tenant-b"}}`))
			},
			wantVerdict: authorization.VerdictViolation,
			wantReason:  authorization.ReasonProtectedMarkerPresent,
		},
		{
			name:        "HTML 403 proxy is inconclusive media_type_mismatch",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`<html>403 Forbidden</html>`))
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonMediaTypeMismatch,
		},
		{
			name:        "conflicting Content-Type headers are inconclusive media_type_mismatch",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Add("Content-Type", "application/json")
				w.Header().Add("Content-Type", "text/html")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonMediaTypeMismatch,
		},
		{
			name:        "undeclared empty 403 body is assertion_not_evaluable",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonAssertionNotEvaluable,
		},
		{
			name:        "oversized response body is response_too_large",
			maxRespSize: 64,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"padding":"` + strings.Repeat("a", 200) + `"}`))
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonResponseTooLarge,
		},
		{
			name:        "premature EOF body is response_truncated",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				if hj, ok := w.(http.Hijacker); ok {
					conn, buf, err := hj.Hijack()
					if err == nil {
						_, _ = buf.WriteString("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"partial\":")
						_ = buf.Flush()
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonResponseTruncated,
		},
		{
			name:        "302 redirect is redirect_observed",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/login")
				w.WriteHeader(http.StatusFound)
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonRedirectObserved,
		},
		{
			name:        "429 is rate_limited",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonRateLimited,
		},
		{
			name:        "503 is server_error",
			maxRespSize: 4096,
			timeoutSec:  5.0,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonServerError,
		},
		{
			name:        "per-request timeout is transport_timeout",
			maxRespSize: 4096,
			timeoutSec:  0.15,
			denyHandler: func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(350 * time.Millisecond):
					w.WriteHeader(http.StatusForbidden)
				case <-r.Context().Done():
				}
			},
			wantVerdict: authorization.VerdictInconclusive,
			wantReason:  authorization.ReasonTransportTimeout,
		},
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/health":
					w.WriteHeader(http.StatusOK)
				case "/documents/own", "/documents/extra":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"document":{"ok":true}}`))
				case "/documents/other":
					tc.denyHandler(w, r)
				}
			}))
			defer srv.Close()

			c, p := buildRunnerCaseAndPolicy(t, srv.URL, tc.maxRespSize, tc.timeoutSec)
			res, err := execution.RunAuthorizationCase(t.Context(), c, p, time.Now().UTC(), func(string) (string, bool) {
				return "valid-token", true
			})
			if err != nil {
				t.Fatalf("RunAuthorizationCase: %v", err)
			}
			byID := resultsByOpID(res)
			got := byID["tenant-a-deny"]
			if got.Verdict() != tc.wantVerdict || got.Reason() != tc.wantReason {
				t.Fatalf("tenant-a-deny = (%v, %v); want (%v, %v)", got.Verdict(), got.Reason(), tc.wantVerdict, tc.wantReason)
			}
		})
	}
}

func TestRunAuthorizationCaseDeadlinePropagation(t *testing.T) {
	var mu sync.Mutex
	var paths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"document":{"ok":true}}`))
		}
	}))
	defer srv.Close()

	// Rate 2 req/s (500ms interval) with a 150ms batch deadline guarantees the
	// first operation (public-control) completes and the second operation hits
	// the shared batch deadline before any further HTTP request is sent.
	c, p := buildRunnerCaseAndPolicyWithRate(t, srv.URL, 4096, 5.0, 2.0)
	res, err := execution.RunAuthorizationCase(
		t.Context(),
		c,
		p,
		time.Now().UTC(),
		func(string) (string, bool) { return "valid-token", true },
		execution.AuthorizationClientOptions{Deadline: 150 * time.Millisecond},
	)
	if err != nil {
		t.Fatalf("RunAuthorizationCase: %v", err)
	}

	mu.Lock()
	sentPaths := append([]string(nil), paths...)
	mu.Unlock()
	if len(sentPaths) != 1 || sentPaths[0] != "/health" {
		t.Fatalf("sent paths = %v; want [/health] only", sentPaths)
	}
	if res.RequestsUsed() != 1 {
		t.Fatalf("RequestsUsed = %d; want 1", res.RequestsUsed())
	}

	byID := resultsByOpID(res)
	if pub := byID["public-control"]; pub.Verdict() != authorization.VerdictConforms || pub.Reason() != authorization.ReasonDeclaredAllowObservedSuccess {
		t.Fatalf("public-control = (%v, %v); want (conforms, declared_allow_observed_success)", pub.Verdict(), pub.Reason())
	}
	for _, opID := range []string{"tenant-a-control", "tenant-a-allow-extra", "tenant-a-deny"} {
		got := byID[opID]
		if got.Verdict() != authorization.VerdictInconclusive || got.Reason() != authorization.ReasonExecutionDeadlineExceeded {
			t.Fatalf("%s = (%v, %v); want (inconclusive, execution_deadline_exceeded)", opID, got.Verdict(), got.Reason())
		}
	}
}

func TestRunAuthorizationBatchValidatesDefaultHeadersBeforeCredentialLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, p := buildRunnerCaseAndPolicy(t, srv.URL, 4096, 5.0)
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"invalid header syntax", map[string]string{"Bad Header": "value"}},
		{"reserved header", map[string]string{"Authorization": "Bearer override"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookupCalls := 0
			_, err := execution.RunAuthorizationBatch(
				t.Context(),
				[]authorization.Case{c},
				p,
				time.Now().UTC(),
				func(string) (string, bool) {
					lookupCalls++
					return "valid-token", true
				},
				execution.AuthorizationClientOptions{DefaultHeaders: tc.headers},
			)
			if err == nil {
				t.Fatalf("RunAuthorizationBatch accepted %s", tc.name)
			}
			if lookupCalls != 0 {
				t.Fatalf("credential lookup called %d times before header validation; want 0", lookupCalls)
			}
		})
	}
}

func TestRunAuthorizationBatchResolvesCredentialsOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/documents/own", "/documents/extra":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"document":{"ok":true}}`))
		case "/documents/other":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		}
	}))
	defer srv.Close()

	c, p := buildRunnerCaseAndPolicy(t, srv.URL, 4096, 5.0)
	// One-shot lookup: only returns the token on the first call.
	lookupCalls := 0
	results, err := execution.RunAuthorizationBatch(
		t.Context(),
		[]authorization.Case{c, c},
		p,
		time.Now().UTC(),
		func(name string) (string, bool) {
			lookupCalls++
			if lookupCalls == 1 && name == "VINTAR_RUNNER_TOKEN_A" {
				return "one-shot-token", true
			}
			return "", false
		},
	)
	if err != nil {
		t.Fatalf("RunAuthorizationBatch failed with one-shot lookup: %v", err)
	}
	if lookupCalls != 1 {
		t.Fatalf("lookupCalls = %d; want 1", lookupCalls)
	}
	if len(results) != 2 {
		t.Fatalf("len(results) = %d; want 2", len(results))
	}
}

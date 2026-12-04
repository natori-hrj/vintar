package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
)

func buildCLIAuthzFixture(t *testing.T, origin string) (caseTOML string, policyJSON string) {
	t.Helper()
	caseTOML = fmt.Sprintf(`
version = 1
id = "cli-tenant-read"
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
id = "tenant-a-control"
identity_id = "tenant-a"
resource_id = "own-doc"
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
id = "tenant-a-deny"
identity_id = "tenant-a"
resource_id = "other-doc"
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
`, origin, origin, origin, origin, origin, origin)

	c, err := authorization.Parse([]byte(caseTOML))
	if err != nil {
		t.Fatalf("authorization.Parse: %v", err)
	}
	policyDoc := map[string]any{
		"schema_version": 1,
		"policy_type":    "authorization_execution",
		"identities": []any{
			map[string]any{
				"identity_id":     "tenant-a",
				"authentication":  "required",
				"credential_kind": "bearer",
				"env_var":         "VINTAR_CLI_AUTHZ_TOKEN_A",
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
					map[string]any{"operation_id": "tenant-a-control", "identity_id": "tenant-a", "method": "GET", "path": "/documents/own", "expected": "allow"},
					map[string]any{"operation_id": "tenant-a-deny", "identity_id": "tenant-a", "method": "GET", "path": "/documents/other", "expected": "deny"},
					map[string]any{"operation_id": "public-control", "identity_id": "public-user", "method": "GET", "path": "/health", "expected": "allow"},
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
	raw, err := json.Marshal(policyDoc)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return caseTOML, string(raw)
}

func TestAuthzVerifyHelp(t *testing.T) {
	for _, args := range [][]string{{"authz", "--help"}, {"authz", "verify", "--help"}} {
		var out, stderr bytes.Buffer
		if code := Run(t.Context(), args, &out, &stderr); code != 0 || stderr.Len() != 0 || !strings.Contains(out.String(), "verify") {
			t.Fatalf("args=%v exit=%d stdout=%q stderr=%q", args, code, out.String(), stderr.String())
		}
	}
}

func TestAuthzVerifyPreflightFailuresSendZeroRequests(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	casesDir := filepath.Join(dir, "cases")
	if err := os.Mkdir(casesDir, 0750); err != nil {
		t.Fatal(err)
	}
	caseTOML, policyJSON := buildCLIAuthzFixture(t, srv.URL)
	if err := os.WriteFile(filepath.Join(casesDir, "case.toml"), []byte(caseTOML), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	const tokenCanary = "CLI_SECRET_CANARY_4242"

	cases := []struct {
		name      string
		args      []string
		targetEnv string
		policyEnv string
		tokenEnv  string
	}{
		{
			name:      "missing --authorized",
			args:      []string{"authz", "verify", "--cases", "cases"},
			targetEnv: srv.URL,
			policyEnv: policyJSON,
			tokenEnv:  tokenCanary,
		},
		{
			name:      "non-loopback target",
			args:      []string{"authz", "verify", "--cases", "cases", "--authorized"},
			targetEnv: "https://example.invalid",
			policyEnv: policyJSON,
			tokenEnv:  tokenCanary,
		},
		{
			name:      "missing policy",
			args:      []string{"authz", "verify", "--cases", "cases", "--authorized"},
			targetEnv: srv.URL,
			policyEnv: "",
			tokenEnv:  tokenCanary,
		},
		{
			name:      "policy digest mismatch",
			args:      []string{"authz", "verify", "--cases", "cases", "--authorized"},
			targetEnv: srv.URL,
			policyEnv: strings.Replace(policyJSON, `"cli-tenant-read"`, `"wrong-case-id"`, 1),
			tokenEnv:  tokenCanary,
		},
		{
			name:      "missing credential env var",
			args:      []string{"authz", "verify", "--cases", "cases", "--authorized"},
			targetEnv: srv.URL,
			policyEnv: policyJSON,
			tokenEnv:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			t.Setenv("VINTAR_TARGET_ORIGIN", tc.targetEnv)
			t.Setenv(execution.EnvAuthorizationPolicyJSON, tc.policyEnv)
			t.Setenv(execution.EnvAuthorizationPolicyFile, "")
			t.Setenv("VINTAR_CLI_AUTHZ_TOKEN_A", tc.tokenEnv)

			var out, stderr bytes.Buffer
			code := Run(t.Context(), tc.args, &out, &stderr)
			if code != 2 || out.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("exit=%d stdout=%q stderr=%q; want exit 2, empty stdout, non-empty stderr", code, out.String(), stderr.String())
			}
			if hits.Load() != 0 {
				t.Fatalf("preflight failure sent %d requests; want 0", hits.Load())
			}
			if strings.Contains(stderr.String(), tokenCanary) || strings.Contains(stderr.String(), "VINTAR_CLI_AUTHZ_TOKEN_A") {
				t.Fatalf("stderr leaked secret or env var name: %q", stderr.String())
			}
		})
	}
}

func TestAuthzVerifyPolicyPrecedenceAndExitCodes(t *testing.T) {
	const tokenCanary = "CLI_TOKEN_CANARY_9001"
	const bodyCanary = "CLI_BODY_CANARY_9002"

	mode := "pass"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/documents/own":
			if mode == "inconclusive" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"document":{"secret":%q}}`, bodyCanary)
		case "/documents/other":
			w.Header().Set("Content-Type", "application/json")
			if mode == "fail" {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"document":{"leaked":%q}}`, bodyCanary)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	casesDir := filepath.Join(dir, "cases")
	if err := os.Mkdir(casesDir, 0750); err != nil {
		t.Fatal(err)
	}
	caseTOML, policyJSON := buildCLIAuthzFixture(t, srv.URL)
	if err := os.WriteFile(filepath.Join(casesDir, "case.toml"), []byte(caseTOML), 0600); err != nil {
		t.Fatal(err)
	}
	// Write an invalid policy file to prove inline JSON takes precedence over file.
	badPolicyFile := filepath.Join(dir, "bad-policy.json")
	if err := os.WriteFile(badPolicyFile, []byte(`{"invalid":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	t.Setenv("VINTAR_TARGET_ORIGIN", srv.URL)
	t.Setenv(execution.EnvAuthorizationPolicyJSON, policyJSON)
	t.Setenv(execution.EnvAuthorizationPolicyFile, badPolicyFile)
	t.Setenv("VINTAR_CLI_AUTHZ_TOKEN_A", tokenCanary)

	for _, tc := range []struct {
		mode     string
		wantExit int
	}{
		{"pass", 0},
		{"fail", 1},
		{"inconclusive", 3},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			mode = tc.mode
			var out, stderr bytes.Buffer
			code := Run(t.Context(), []string{"authz", "verify", "--cases", "cases", "--authorized", "--pretty"}, &out, &stderr)
			if code != tc.wantExit || stderr.Len() != 0 {
				t.Fatalf("exit=%d (want %d) stderr=%q", code, tc.wantExit, stderr.String())
			}
			for _, canary := range []string{tokenCanary, bodyCanary, srv.URL} {
				if strings.Contains(out.String(), canary) {
					t.Fatalf("stdout report leaked %q", canary)
				}
			}
			parsed, err := report.ParseAuthorizationReport(out.Bytes())
			if err != nil {
				t.Fatalf("ParseAuthorizationReport: %v", err)
			}
			if err := parsed.ValidateSummary(code); err != nil {
				t.Fatalf("ValidateSummary: %v", err)
			}
		})
	}

	// Canceled context exits 130 with empty stdout.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, stderr bytes.Buffer
	if code := Run(ctx, []string{"authz", "verify", "--cases", "cases", "--authorized"}, &out, &stderr); code != 130 || out.Len() != 0 {
		t.Fatalf("canceled run = (%d, %q, %q); want (130, empty stdout)", code, out.String(), stderr.String())
	}
}

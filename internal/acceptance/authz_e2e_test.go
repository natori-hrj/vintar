package acceptance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
)

func TestAuthzVerifyE2EAllCategoriesAndExitCodes(t *testing.T) {
	root := repoRoot(t)
	binary := productBinary(t, root)
	authzSchema := compilePublishedSchemas(t, root, authorizationReportSchema)[authorizationReportSchema]

	const (
		tokenTenantA = "E2E_SYNTH_TOKEN_TENANT_A_7711"
		tokenTenantB = "E2E_SYNTH_TOKEN_TENANT_B_7722"
		tokenAdmin   = "E2E_SYNTH_TOKEN_ADMIN_7733"
		bodyCanary   = "E2E_SYNTH_BODY_SECRET_8899"
	)

	var (
		requestHits    atomic.Int32
		injectViolate  atomic.Bool
		injectAuthFail atomic.Bool
		timesMu        sync.Mutex
		requestTimes   []time.Time
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHits.Add(1)
		timesMu.Lock()
		requestTimes = append(requestTimes, time.Now())
		timesMu.Unlock()
		auth := r.Header.Get("Authorization")
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if injectAuthFail.Load() && auth == "Bearer "+tokenTenantA {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"expired"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/tenants/a/doc":
			if auth == "Bearer "+tokenTenantA || auth == "Bearer "+tokenAdmin {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"document":{"owner":"a","secret":%q}}`, bodyCanary)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/tenants/b/doc":
			if auth == "Bearer "+tokenTenantB || auth == "Bearer "+tokenAdmin || (injectViolate.Load() && auth == "Bearer "+tokenTenantA) {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"document":{"owner":"b","secret":%q}}`, bodyCanary)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/admin/audit":
			if auth == "Bearer "+tokenAdmin {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"audit":{"entries":1,"secret":%q}}`, bodyCanary)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"admin-only"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not-found"}`))
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	casesDir := filepath.Join(workDir, "cases")
	if err := os.Mkdir(casesDir, 0750); err != nil {
		t.Fatalf("mkdir cases: %v", err)
	}

	type catCase struct {
		file       string
		id         string
		category   string
		denyIdent  string
		denyPath   string
		denyForbid string
	}
	specs := []catCase{
		{"01-idor.toml", "e2e-idor", "idor", "tenant-a", "/tenants/b/doc", "/document"},
		{"02-bola.toml", "e2e-bola", "bola", "tenant-b", "/tenants/a/doc", "/document"},
		{"03-bfla.toml", "e2e-bfla", "bfla", "tenant-a", "/admin/audit", "/audit"},
		{"04-horizontal.toml", "e2e-horizontal", "horizontal_escalation", "tenant-a", "/tenants/b/doc", "/document"},
		{"05-vertical.toml", "e2e-vertical", "vertical_escalation", "tenant-b", "/admin/audit", "/audit"},
		{"06-bac.toml", "e2e-bac", "broken_access_control", "tenant-b", "/admin/audit", "/audit"},
		{"07-tenant.toml", "e2e-tenant", "tenant_isolation", "tenant-a", "/tenants/b/doc", "/document"},
		{"08-unauth.toml", "e2e-unauth", "unauthenticated_access", "public-user", "/tenants/a/doc", "/document"},
	}

	approvals := make([]any, 0, len(specs))
	for _, s := range specs {
		var b strings.Builder
		fmt.Fprintf(&b, "version = 1\nid = %q\ntype = \"authorization.access\"\ncategory = %q\nenvironment_class = \"ci-isolated\"\n\n", s.id, s.category)
		b.WriteString("[[identities]]\nid = \"tenant-a\"\nlabel = \"tenant-a\"\nauthentication = \"required\"\n\n")
		b.WriteString("[[identities]]\nid = \"tenant-b\"\nlabel = \"tenant-b\"\nauthentication = \"required\"\n\n")
		b.WriteString("[[identities]]\nid = \"admin-user\"\nlabel = \"admin-user\"\nauthentication = \"required\"\n\n")
		b.WriteString("[[identities]]\nid = \"public-user\"\nlabel = \"public-user\"\nauthentication = \"none\"\n\n")

		// Positive controls for all 4 identities.
		fmt.Fprintf(&b, "[[operations]]\nid = \"ctrl-a\"\nidentity_id = \"tenant-a\"\nresource_id = \"doc-a\"\ncontrol = \"positive\"\nexpected = \"allow\"\n[operations.request]\nmethod = \"GET\"\nurl = %q\nallowed_origin = %q\n[operations.assertions]\nstatus_codes = [200]\nmedia_type = \"application/json\"\nrequired_json_pointers = [\"/document\"]\nforbidden_json_pointers = []\nallow_empty_body = false\n\n", srv.URL+"/tenants/a/doc", srv.URL)
		fmt.Fprintf(&b, "[[operations]]\nid = \"ctrl-b\"\nidentity_id = \"tenant-b\"\nresource_id = \"doc-b\"\ncontrol = \"positive\"\nexpected = \"allow\"\n[operations.request]\nmethod = \"GET\"\nurl = %q\nallowed_origin = %q\n[operations.assertions]\nstatus_codes = [200]\nmedia_type = \"application/json\"\nrequired_json_pointers = [\"/document\"]\nforbidden_json_pointers = []\nallow_empty_body = false\n\n", srv.URL+"/tenants/b/doc", srv.URL)
		fmt.Fprintf(&b, "[[operations]]\nid = \"ctrl-admin\"\nidentity_id = \"admin-user\"\nresource_id = \"audit\"\ncontrol = \"positive\"\nexpected = \"allow\"\n[operations.request]\nmethod = \"GET\"\nurl = %q\nallowed_origin = %q\n[operations.assertions]\nstatus_codes = [200]\nmedia_type = \"application/json\"\nrequired_json_pointers = [\"/audit\"]\nforbidden_json_pointers = []\nallow_empty_body = false\n\n", srv.URL+"/admin/audit", srv.URL)
		fmt.Fprintf(&b, "[[operations]]\nid = \"ctrl-public\"\nidentity_id = \"public-user\"\nresource_id = \"health\"\ncontrol = \"positive\"\nexpected = \"allow\"\n[operations.request]\nmethod = \"GET\"\nurl = %q\nallowed_origin = %q\n[operations.assertions]\nstatus_codes = [200]\nrequired_json_pointers = []\nforbidden_json_pointers = []\nallow_empty_body = true\n\n", srv.URL+"/health", srv.URL)

		// Category-specific deny cell.
		fmt.Fprintf(&b, "[[operations]]\nid = \"deny\"\nidentity_id = %q\nresource_id = \"deny-res\"\ncontrol = \"negative\"\nexpected = \"deny\"\n[operations.request]\nmethod = \"GET\"\nurl = %q\nallowed_origin = %q\n[operations.assertions]\nstatus_codes = [403]\nmedia_type = \"application/json\"\nrequired_json_pointers = []\nforbidden_json_pointers = [%q]\nallow_empty_body = false\n", s.denyIdent, srv.URL+s.denyPath, srv.URL, s.denyForbid)

		opApprovals := []any{
			map[string]any{"operation_id": "ctrl-a", "identity_id": "tenant-a", "method": "GET", "path": "/tenants/a/doc", "expected": "allow"},
			map[string]any{"operation_id": "ctrl-b", "identity_id": "tenant-b", "method": "GET", "path": "/tenants/b/doc", "expected": "allow"},
			map[string]any{"operation_id": "ctrl-admin", "identity_id": "admin-user", "method": "GET", "path": "/admin/audit", "expected": "allow"},
			map[string]any{"operation_id": "ctrl-public", "identity_id": "public-user", "method": "GET", "path": "/health", "expected": "allow"},
			map[string]any{"operation_id": "deny", "identity_id": s.denyIdent, "method": "GET", "path": s.denyPath, "expected": "deny"},
		}

		rawCase := []byte(b.String())
		parsedCase, err := authorization.Parse(rawCase)
		if err != nil {
			t.Fatalf("authorization.Parse(%s): %v", s.id, err)
		}
		if err := os.WriteFile(filepath.Join(casesDir, s.file), rawCase, 0600); err != nil {
			t.Fatalf("write %s: %v", s.file, err)
		}
		approvals = append(approvals, map[string]any{
			"case_id":           parsedCase.ID(),
			"case_sha256":       parsedCase.SHA256(),
			"origin":            srv.URL,
			"environment_class": parsedCase.EnvironmentClass(),
			"operations":        opApprovals,
		})
	}

	policyDoc := map[string]any{
		"schema_version": 1,
		"policy_type":    "authorization_execution",
		"identities": []any{
			map[string]any{"identity_id": "tenant-a", "authentication": "required", "credential_kind": "bearer", "env_var": "VINTAR_E2E_TOKEN_A", "header_name": "Authorization"},
			map[string]any{"identity_id": "tenant-b", "authentication": "required", "credential_kind": "bearer", "env_var": "VINTAR_E2E_TOKEN_B", "header_name": "Authorization"},
			map[string]any{"identity_id": "admin-user", "authentication": "required", "credential_kind": "bearer", "env_var": "VINTAR_E2E_TOKEN_ADMIN", "header_name": "Authorization"},
			map[string]any{"identity_id": "public-user", "authentication": "none"},
		},
		"approvals": approvals,
		"limits": map[string]any{
			"max_requests":            64,
			"max_requests_per_second": 10.0,
			"max_timeout_seconds":     5.0,
			"max_response_size":       4096,
		},
	}
	policyBytes, err := json.Marshal(policyDoc)
	if err != nil {
		t.Fatalf("json.Marshal policy: %v", err)
	}
	policyFile := filepath.Join(workDir, "authz-policy.json")
	if err := os.WriteFile(policyFile, policyBytes, 0600); err != nil {
		t.Fatalf("write policy file: %v", err)
	}

	baseEnv := func(policyEnv ...string) []string {
		env := []string{
			"VINTAR_TARGET_ORIGIN=" + srv.URL,
			"VINTAR_E2E_TOKEN_A=" + tokenTenantA,
			"VINTAR_E2E_TOKEN_B=" + tokenTenantB,
			"VINTAR_E2E_TOKEN_ADMIN=" + tokenAdmin,
		}
		return append(env, policyEnv...)
	}

	assertNoSecrets := func(t *testing.T, inv invocation) {
		t.Helper()
		for _, canary := range []string{tokenTenantA, tokenTenantB, tokenAdmin, bodyCanary, srv.URL} {
			if strings.Contains(inv.stdout, canary) {
				t.Fatalf("stdout leaked canary %q", canary)
			}
			if strings.Contains(inv.stderr, canary) {
				t.Fatalf("stderr leaked canary %q", canary)
			}
		}
	}

	// 1. Exit 0 (pass) across all 8 categories using VINTAR_AUTHORIZATION_POLICY_FILE.
	t.Run("exit-0-all-categories-pass", func(t *testing.T) {
		injectViolate.Store(false)
		injectAuthFail.Store(false)
		timesMu.Lock()
		requestTimes = nil
		timesMu.Unlock()
		inv := runProductWithEnvTimeout(t, binary, workDir, 20*time.Second,
			baseEnv(execution.EnvAuthorizationPolicyFile+"="+policyFile),
			"authz", "verify", "--cases", "cases", "--authorized",
		)
		assertNoSecrets(t, inv)
		if inv.code != 0 || inv.stderr != "" {
			t.Fatalf("exit=%d stderr=%q; want 0", inv.code, inv.stderr)
		}
		if err := authzSchema.Validate(decodeSchemaJSON(t, "e2e-pass", []byte(inv.stdout))); err != nil {
			t.Fatalf("schema validation failed: %v", err)
		}
		rep, err := report.ParseAuthorizationReport([]byte(inv.stdout))
		if err != nil {
			t.Fatalf("ParseAuthorizationReport: %v", err)
		}
		if err := rep.ValidateSummary(0); err != nil {
			t.Fatalf("ValidateSummary(0): %v", err)
		}
		if rep.ExecutedCount != 8 || rep.Counts.Pass != 8 {
			t.Fatalf("executed=%d pass=%d; want 8/8", rep.ExecutedCount, rep.Counts.Pass)
		}
		// Verify shared rate-limit spacing does not reset at case boundaries
		// (40 requests across 8 cases at 10 req/s => 39 intervals * 100ms = 3.9s;
		// resetting at the 7 case boundaries would drop total span to ~3.2s).
		timesMu.Lock()
		stamps := append([]time.Time(nil), requestTimes...)
		timesMu.Unlock()
		if len(stamps) != 40 {
			t.Fatalf("observed %d requests; want 40", len(stamps))
		}
		if totalSpan := stamps[len(stamps)-1].Sub(stamps[0]); totalSpan < 3700*time.Millisecond {
			t.Fatalf("shared rate-limit span across 8 cases = %v; want >= 3.7s (case boundaries may have reset pacing)", totalSpan)
		}
	})

	// 2. Exit 1 (violation) using VINTAR_AUTHORIZATION_POLICY_JSON.
	t.Run("exit-1-violation", func(t *testing.T) {
		injectViolate.Store(true)
		injectAuthFail.Store(false)
		inv := runProductWithEnvTimeout(t, binary, workDir, 20*time.Second,
			baseEnv(execution.EnvAuthorizationPolicyJSON+"="+string(policyBytes)),
			"authz", "verify", "--cases", "cases/01-idor.toml", "--authorized",
		)
		assertNoSecrets(t, inv)
		if inv.code != 1 || inv.stderr != "" {
			t.Fatalf("exit=%d stderr=%q; want 1", inv.code, inv.stderr)
		}
		if err := authzSchema.Validate(decodeSchemaJSON(t, "e2e-fail", []byte(inv.stdout))); err != nil {
			t.Fatalf("schema validation failed: %v", err)
		}
		rep, err := report.ParseAuthorizationReport([]byte(inv.stdout))
		if err != nil {
			t.Fatalf("ParseAuthorizationReport: %v", err)
		}
		if err := rep.ValidateSummary(1); err != nil {
			t.Fatalf("ValidateSummary(1): %v", err)
		}
	})

	// 3. Exit 3 (inconclusive via positive control 401).
	t.Run("exit-3-inconclusive", func(t *testing.T) {
		injectViolate.Store(false)
		injectAuthFail.Store(true)
		inv := runProductWithEnvTimeout(t, binary, workDir, 20*time.Second,
			baseEnv(execution.EnvAuthorizationPolicyJSON+"="+string(policyBytes)),
			"authz", "verify", "--cases", "cases/01-idor.toml", "--authorized",
		)
		assertNoSecrets(t, inv)
		if inv.code != 3 || inv.stderr != "" {
			t.Fatalf("exit=%d stderr=%q; want 3", inv.code, inv.stderr)
		}
		if err := authzSchema.Validate(decodeSchemaJSON(t, "e2e-inconclusive", []byte(inv.stdout))); err != nil {
			t.Fatalf("schema validation failed: %v", err)
		}
		rep, err := report.ParseAuthorizationReport([]byte(inv.stdout))
		if err != nil {
			t.Fatalf("ParseAuthorizationReport: %v", err)
		}
		if err := rep.ValidateSummary(3); err != nil {
			t.Fatalf("ValidateSummary(3): %v", err)
		}
	})

	// 4. Exit 2 fail-closed preflight checks send zero requests and empty stdout.
	t.Run("exit-2-preflight-zero-requests", func(t *testing.T) {
		injectViolate.Store(false)
		injectAuthFail.Store(false)
		for _, tc := range []struct {
			name string
			env  []string
			args []string
		}{
			{
				name: "missing --authorized",
				env:  baseEnv(execution.EnvAuthorizationPolicyJSON + "=" + string(policyBytes)),
				args: []string{"authz", "verify", "--cases", "cases"},
			},
			{
				name: "non-loopback target",
				env: []string{
					"VINTAR_TARGET_ORIGIN=https://remote.example.invalid",
					execution.EnvAuthorizationPolicyJSON + "=" + string(policyBytes),
					"VINTAR_E2E_TOKEN_A=" + tokenTenantA,
				},
				args: []string{"authz", "verify", "--cases", "cases", "--authorized"},
			},
			{
				name: "policy mismatch",
				env:  baseEnv(execution.EnvAuthorizationPolicyJSON + "=" + strings.Replace(string(policyBytes), `"e2e-idor"`, `"other-case"`, 1)),
				args: []string{"authz", "verify", "--cases", "cases", "--authorized"},
			},
			{
				name: "batch credential expiry shorter than full-batch duration plus margin",
				env: func() []string {
					var doc map[string]any
					if err := json.Unmarshal(policyBytes, &doc); err != nil {
						t.Fatalf("json.Unmarshal: %v", err)
					}
					idents := doc["identities"].([]any)
					// 100s covers a single 5-op case (~86s) but NOT the 8-case / 40-op batch (~264s).
					idents[0].(map[string]any)["expires_at"] = time.Now().UTC().Add(100 * time.Second).Format(time.RFC3339)
					shortExpiryPolicy, err := json.Marshal(doc)
					if err != nil {
						t.Fatalf("json.Marshal: %v", err)
					}
					return baseEnv(execution.EnvAuthorizationPolicyJSON + "=" + string(shortExpiryPolicy))
				}(),
				args: []string{"authz", "verify", "--cases", "cases", "--authorized"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				requestHits.Store(0)
				inv := runProductWithEnvTimeout(t, binary, workDir, 10*time.Second, tc.env, tc.args...)
				assertNoSecrets(t, inv)
				if inv.code != 2 || inv.stdout != "" || inv.stderr == "" {
					t.Fatalf("exit=%d stdout=%q stderr=%q; want exit 2, empty stdout, redacted stderr", inv.code, inv.stdout, inv.stderr)
				}
				if requestHits.Load() != 0 {
					t.Fatalf("preflight failure sent %d requests; want 0", requestHits.Load())
				}
			})
		}
	})
}

func TestAuthzVerifyDoesNotLeakUnsolicitedKeepAliveBytesToStderr(t *testing.T) {
	root := repoRoot(t)
	binary := productBinary(t, root)

	const unsolicitedCanary = "UNSOLICITED_KEEPALIVE_CANARY_65432"
	const tokenCanary = "E2E_KEEPALIVE_TOKEN_11223"

	var firstSent atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/documents/own":
			if !firstSent.Swap(true) {
				if hj, ok := w.(http.Hijacker); ok {
					conn, buf, err := hj.Hijack()
					if err == nil {
						body := `{"document":{"ok":true}}`
						_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
						_ = buf.Flush()
						// Push unsolicited bytes onto the idle keep-alive connection.
						// Without silencing stdlib log in cmd/vintar, net/http writes
						// the leading bytes directly to process stderr.
						time.Sleep(15 * time.Millisecond)
						_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nX-Leak: " + unsolicitedCanary + "\r\n\r\n"))
						time.Sleep(30 * time.Millisecond)
						_ = conn.Close()
						return
					}
				}
			}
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

	workDir := t.TempDir()
	casesDir := filepath.Join(workDir, "cases")
	if err := os.Mkdir(casesDir, 0750); err != nil {
		t.Fatalf("mkdir cases: %v", err)
	}
	caseSrc := strings.ReplaceAll(authorizationCaseFixture, "https://placeholder.invalid", srv.URL)
	c, err := authorization.Parse([]byte(caseSrc))
	if err != nil {
		t.Fatalf("authorization.Parse: %v", err)
	}
	if err := os.WriteFile(filepath.Join(casesDir, "case.toml"), []byte(caseSrc), 0600); err != nil {
		t.Fatalf("write case: %v", err)
	}

	policyDoc := map[string]any{
		"schema_version": 1,
		"policy_type":    "authorization_execution",
		"identities": []any{
			map[string]any{"identity_id": "tenant-a-reader", "authentication": "required", "credential_kind": "bearer", "env_var": "VINTAR_KA_TOKEN_A", "header_name": "Authorization"},
			map[string]any{"identity_id": "public-user", "authentication": "none"},
		},
		"approvals": []any{
			map[string]any{
				"case_id":           c.ID(),
				"case_sha256":       c.SHA256(),
				"origin":            srv.URL,
				"environment_class": c.EnvironmentClass(),
				"operations": []any{
					map[string]any{"operation_id": "tenant-a-control", "identity_id": "tenant-a-reader", "method": "GET", "path": "/documents/own", "expected": "allow"},
					map[string]any{"operation_id": "tenant-a-deny", "identity_id": "tenant-a-reader", "method": "GET", "path": "/documents/other", "expected": "deny"},
					map[string]any{"operation_id": "public-control", "identity_id": "public-user", "method": "GET", "path": "/health", "expected": "allow"},
				},
			},
		},
		"limits": map[string]any{
			"max_requests":            10,
			"max_requests_per_second": 5.0,
			"max_timeout_seconds":     5.0,
			"max_response_size":       4096,
		},
	}
	policyBytes, err := json.Marshal(policyDoc)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	inv := runProductWithEnvTimeout(t, binary, workDir, 10*time.Second, []string{
		"VINTAR_TARGET_ORIGIN=" + srv.URL,
		execution.EnvAuthorizationPolicyJSON + "=" + string(policyBytes),
		"VINTAR_KA_TOKEN_A=" + tokenCanary,
	}, "authz", "verify", "--cases", "cases", "--authorized")

	if strings.Contains(inv.stderr, unsolicitedCanary) || strings.Contains(inv.stderr, "Unsolicited response") {
		t.Fatalf("process stderr leaked unsolicited keep-alive bytes: %q", inv.stderr)
	}
	if strings.Contains(inv.stdout, unsolicitedCanary) || strings.Contains(inv.stdout, tokenCanary) {
		t.Fatalf("process stdout leaked canary: %q", inv.stdout)
	}
	if inv.code != 0 || inv.stderr != "" {
		t.Fatalf("exit=%d stderr=%q; want 0 and empty stderr", inv.code, inv.stderr)
	}
}

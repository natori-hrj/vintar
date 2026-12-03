package execution_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
)

const loopbackAuthzCaseTOML = `
version = 1
id = "tenant-document-read"
type = "authorization.access"
category = "tenant_isolation"
environment_class = "ci-isolated"

[[identities]]
id = "tenant-a-reader"
label = "reader-a"
authentication = "required"

[[identities]]
id = "public-user"
label = "public-user"
authentication = "none"

[[operations]]
id = "tenant-a-control"
identity_id = "tenant-a-reader"
resource_id = "own-document"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "http://127.0.0.1:8080/documents/own"
allowed_origin = "http://127.0.0.1:8080"
[operations.assertions]
status_codes = [200]
media_type = "application/json"
required_json_pointers = ["/document"]
forbidden_json_pointers = []
allow_empty_body = false

[[operations]]
id = "tenant-a-deny"
identity_id = "tenant-a-reader"
resource_id = "other-document"
control = "negative"
expected = "deny"
[operations.request]
method = "GET"
url = "http://127.0.0.1:8080/documents/other"
allowed_origin = "http://127.0.0.1:8080"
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
url = "http://127.0.0.1:8080/health"
allowed_origin = "http://127.0.0.1:8080"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true
`

func mustParseAuthzCase(t *testing.T, src string) authorization.Case {
	t.Helper()
	c, err := authorization.Parse([]byte(src))
	if err != nil {
		t.Fatalf("authorization.Parse: %v", err)
	}
	return c
}

func validAuthzPolicyJSON(t *testing.T, c authorization.Case, expiresAt string) []byte {
	t.Helper()
	authIdent := map[string]any{
		"identity_id":     "tenant-a-reader",
		"authentication":  "required",
		"credential_kind": "api_key_header",
		"env_var":         "VINTAR_TEST_AUTHZ_KEY_CANARY",
		"header_name":     "X-API-Key",
	}
	if expiresAt != "" {
		authIdent["expires_at"] = expiresAt
	}
	doc := map[string]any{
		"schema_version": 1,
		"policy_type":    "authorization_execution",
		"identities": []any{
			authIdent,
			map[string]any{
				"identity_id":    "public-user",
				"authentication": "none",
			},
		},
		"approvals": []any{
			map[string]any{
				"case_id":           c.ID(),
				"case_sha256":       c.SHA256(),
				"origin":            "http://127.0.0.1:8080",
				"environment_class": c.EnvironmentClass(),
				"operations": []any{
					map[string]any{
						"operation_id": "tenant-a-control",
						"identity_id":  "tenant-a-reader",
						"method":       "GET",
						"path":         "/documents/own",
						"expected":     "allow",
					},
					map[string]any{
						"operation_id": "tenant-a-deny",
						"identity_id":  "tenant-a-reader",
						"method":       "GET",
						"path":         "/documents/other",
						"expected":     "deny",
					},
					map[string]any{
						"operation_id": "public-control",
						"identity_id":  "public-user",
						"method":       "GET",
						"path":         "/health",
						"expected":     "allow",
					},
				},
			},
		},
		"limits": map[string]any{
			"max_requests":            10,
			"max_requests_per_second": 2.0,
			"max_timeout_seconds":     5.0,
			"max_response_size":       65536,
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("json.Marshal policy: %v", err)
	}
	return raw
}

func assertAuthzCode(t *testing.T, err error, want execution.AuthzCode, canaries ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	got, ok := execution.AuthzCodeOf(err)
	if !ok {
		t.Fatalf("error %q has no AuthzCode", err)
	}
	if got != want {
		t.Fatalf("code = %q; want %q (err: %v)", got, want, err)
	}
	if errors.Unwrap(err) != nil {
		t.Fatalf("authorization error must not wrap underlying error: %v", errors.Unwrap(err))
	}
	for _, canary := range canaries {
		if canary != "" && strings.Contains(err.Error(), canary) {
			t.Fatalf("error leaked canary %q: %s", canary, err.Error())
		}
	}
}

func TestParseAndPreflightAuthorizationPolicySuccess(t *testing.T) {
	c := mustParseAuthzCase(t, loopbackAuthzCaseTOML)
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	// Conservative duration: 3 * 5s + (3 - 1) / 2.0s = 16s. Plus 60s margin = 76s.
	// 77s in the future must pass.
	expiry := now.Add(77 * time.Second).Format(time.RFC3339)

	p, err := execution.ParseAuthorizationPolicy(validAuthzPolicyJSON(t, c, expiry))
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}
	if p.Limits().MaxRequests != 10 || p.Limits().MaxResponseSize != 65536 {
		t.Fatalf("unexpected limits: %+v", p.Limits())
	}

	const secretCanary = "super-secret-apikey-canary-98765"
	lookupCalls := 0
	lookup := func(name string) (string, bool) {
		lookupCalls++
		if name == "VINTAR_TEST_AUTHZ_KEY_CANARY" {
			return secretCanary, true
		}
		return "", false
	}

	plan, creds, err := execution.PrepareAuthorizationCredentials(c, p, now, lookup)
	if err != nil {
		t.Fatalf("PrepareAuthorizationCredentials: %v", err)
	}
	if lookupCalls != 1 {
		t.Fatalf("lookupCalls = %d; want 1 (only required identity)", lookupCalls)
	}
	if plan.PlannedDuration() != 16*time.Second {
		t.Fatalf("PlannedDuration = %v; want 16s", plan.PlannedDuration())
	}
	if len(creds) != 1 {
		t.Fatalf("len(creds) = %d; want 1", len(creds))
	}
	if _, ok := creds["public-user"]; ok {
		t.Fatal("unauthenticated identity must not have a resolved credential")
	}

	// Reserved headers include host, authorization, and x-api-key.
	if err := plan.CheckHeaders(map[string]string{"Accept": "application/json"}); err != nil {
		t.Fatalf("CheckHeaders valid: %v", err)
	}
	for _, bad := range []map[string]string{
		{"Host": "127.0.0.1:8080"},
		{"Authorization": "Bearer forged"},
		{"x-api-key": "forged"},
		{"X-Custom": "1", "x-custom": "2"},
	} {
		err := plan.CheckHeaders(bad)
		assertAuthzCode(t, err, execution.AuthzCodeAuthCollision)
	}

	// Apply credential to a clean header map and verify formatting redaction.
	headers := map[string]string{"Accept": "application/json"}
	if err := creds["tenant-a-reader"].Apply(headers); err != nil {
		t.Fatalf("Apply credential: %v", err)
	}
	if headers["X-API-Key"] != secretCanary {
		t.Fatal("credential header was not applied")
	}

	// Formatting must never reveal secrets, env vars, origins, or paths.
	canaries := []string{secretCanary, "VINTAR_TEST_AUTHZ_KEY_CANARY", "127.0.0.1", "/documents/own", "X-API-Key"}
	values := []any{
		p,
		*p,
		p.Identities()[0],
		p.Approvals()[0],
		p.Approvals()[0].Operations()[0],
		plan,
		*plan,
		plan.Identities()[0],
		plan.Identities()[0].Operations()[0],
		creds["tenant-a-reader"],
	}
	for _, v := range values {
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

func TestPreflightRejectsEveryMismatchWithoutReadingCredentials(t *testing.T) {
	baseCase := mustParseAuthzCase(t, loopbackAuthzCaseTOML)
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	validExpiry := now.Add(5 * time.Minute).Format(time.RFC3339)

	mutatePolicy := func(t *testing.T, fn func(map[string]any)) *execution.AuthorizationPolicy {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(validAuthzPolicyJSON(t, baseCase, validExpiry), &doc); err != nil {
			t.Fatalf("unmarshal base policy: %v", err)
		}
		fn(doc)
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal mutated policy: %v", err)
		}
		p, err := execution.ParseAuthorizationPolicy(raw)
		if err != nil {
			t.Fatalf("ParseAuthorizationPolicy mutated: %v", err)
		}
		return p
	}

	nonLoopbackCase := mustParseAuthzCase(t, strings.ReplaceAll(loopbackAuthzCaseTOML, "http://127.0.0.1:8080", "https://placeholder.invalid"))
	unicodeLoopbackCase := mustParseAuthzCase(t, strings.ReplaceAll(loopbackAuthzCaseTOML, "http://127.0.0.1:8080", "http://127。0。0。1:8080"))

	tests := []struct {
		name string
		c    authorization.Case
		p    *execution.AuthorizationPolicy
		now  time.Time
		code execution.AuthzCode
	}{
		{
			name: "nil policy",
			c:    baseCase,
			p:    nil,
			now:  now,
			code: execution.AuthzCodeApprovalMismatch,
		},
		{
			name: "missing case approval",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["approvals"].([]any)[0].(map[string]any)["case_id"] = "other-case"
			}),
			now:  now,
			code: execution.AuthzCodeApprovalMismatch,
		},
		{
			name: "case sha256 mismatch",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["approvals"].([]any)[0].(map[string]any)["case_sha256"] = strings.Repeat("0", 64)
			}),
			now:  now,
			code: execution.AuthzCodeApprovalMismatch,
		},
		{
			name: "environment_class mismatch",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["approvals"].([]any)[0].(map[string]any)["environment_class"] = "staging"
			}),
			now:  now,
			code: execution.AuthzCodeApprovalMismatch,
		},
		{
			name: "extra identity in policy",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				idents := doc["identities"].([]any)
				doc["identities"] = append(idents, map[string]any{
					"identity_id":    "extra-user",
					"authentication": "none",
				})
			}),
			now:  now,
			code: execution.AuthzCodeIdentityMismatch,
		},
		{
			name: "authentication mode mismatch",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["identities"].([]any)[0] = map[string]any{
					"identity_id":    "tenant-a-reader",
					"authentication": "none",
				}
			}),
			now:  now,
			code: execution.AuthzCodeIdentityMismatch,
		},
		{
			name: "missing operation approval",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				approval := doc["approvals"].([]any)[0].(map[string]any)
				ops := approval["operations"].([]any)
				approval["operations"] = ops[:2]
			}),
			now:  now,
			code: execution.AuthzCodeOperationMismatch,
		},
		{
			name: "extra operation approval",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				approval := doc["approvals"].([]any)[0].(map[string]any)
				ops := approval["operations"].([]any)
				approval["operations"] = append(ops, map[string]any{
					"operation_id": "extra-op",
					"identity_id":  "public-user",
					"method":       "GET",
					"path":         "/extra",
					"expected":     "allow",
				})
			}),
			now:  now,
			code: execution.AuthzCodeOperationMismatch,
		},
		{
			name: "operation path mismatch",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				approval := doc["approvals"].([]any)[0].(map[string]any)
				approval["operations"].([]any)[0].(map[string]any)["path"] = "/documents/other-path"
			}),
			now:  now,
			code: execution.AuthzCodeOperationMismatch,
		},
		{
			name: "operation expected mismatch",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				approval := doc["approvals"].([]any)[0].(map[string]any)
				approval["operations"].([]any)[1].(map[string]any)["expected"] = "allow"
			}),
			now:  now,
			code: execution.AuthzCodeOperationMismatch,
		},
		{
			name: "operation origin port mismatch",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["approvals"].([]any)[0].(map[string]any)["origin"] = "http://127.0.0.1:9090"
			}),
			now:  now,
			code: execution.AuthzCodeOperationMismatch,
		},
		{
			name: "non-loopback case origin rejected",
			c:    nonLoopbackCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["approvals"].([]any)[0].(map[string]any)["case_sha256"] = nonLoopbackCase.SHA256()
			}),
			now:  now,
			code: execution.AuthzCodePolicyOriginInvalid,
		},
		{
			name: "non-literal unicode separator loopback case origin rejected",
			c:    unicodeLoopbackCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["approvals"].([]any)[0].(map[string]any)["case_sha256"] = unicodeLoopbackCase.SHA256()
			}),
			now:  now,
			code: execution.AuthzCodePolicyOriginInvalid,
		},
		{
			name: "insufficient request budget",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["limits"].(map[string]any)["max_requests"] = 2
			}),
			now:  now,
			code: execution.AuthzCodeRequestBudgetInsufficient,
		},
		{
			name: "expiry does not cover conservative duration plus safety margin",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				// 16s planned + 60s margin = 76s; exact 76s is not strictly after.
				doc["identities"].([]any)[0].(map[string]any)["expires_at"] = now.Add(76 * time.Second).Format(time.RFC3339)
			}),
			now:  now,
			code: execution.AuthzCodeAuthMaterialExpired,
		},
		{
			name: "zero clock rejects expiry",
			c:    baseCase,
			p: mutatePolicy(t, func(doc map[string]any) {
				doc["identities"].([]any)[0].(map[string]any)["expires_at"] = validExpiry
			}),
			now:  time.Time{},
			code: execution.AuthzCodeAuthMaterialExpired,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lookupCalls := 0
			lookup := func(name string) (string, bool) {
				lookupCalls++
				return "secret-canary-must-not-be-read", true
			}
			_, _, err := execution.PrepareAuthorizationCredentials(tc.c, tc.p, tc.now, lookup)
			assertAuthzCode(t, err, tc.code, "secret-canary-must-not-be-read", "VINTAR_TEST_AUTHZ_KEY_CANARY")
			if lookupCalls != 0 {
				t.Fatalf("credential lookup was called %d times on preflight failure; want 0", lookupCalls)
			}
		})
	}
}

func TestParseAuthorizationPolicyRejectsNonLoopbackAndInvalidInputs(t *testing.T) {
	c := mustParseAuthzCase(t, loopbackAuthzCaseTOML)
	base := validAuthzPolicyJSON(t, c, "")

	for _, origin := range []string{
		"https://example.invalid",
		"http://localhost:8080",
		"https://192.0.2.1:8443",
		"http://127.0.0.2:8080",
		"https://[::2]:8443",
		"http://127.0.0.1:0",
		"http://127.0.0.1:65536",
		"http://127.0.0.1:8080/path",
		"http://user:pass@127.0.0.1:8080",
	} {
		t.Run("origin_"+origin, func(t *testing.T) {
			mut := strings.Replace(string(base), "http://127.0.0.1:8080", origin, 1)
			_, err := execution.ParseAuthorizationPolicy([]byte(mut))
			assertAuthzCode(t, err, execution.AuthzCodePolicyOriginInvalid, origin)
		})
	}

	// IPv6 loopback [::1] is accepted.
	ipv6Policy := strings.Replace(string(base), "http://127.0.0.1:8080", "https://[::1]:8443", 1)
	if _, err := execution.ParseAuthorizationPolicy([]byte(ipv6Policy)); err != nil {
		t.Fatalf("ParseAuthorizationPolicy [::1] rejected: %v", err)
	}

	// Path templates, dot segments, and non-normalized paths are rejected.
	for _, tc := range []struct {
		path string
		code execution.AuthzCode
	}{
		{"/documents/{id}", execution.AuthzCodePolicyPathTemplateUnsupported},
		{"/documents/%7Bid%7D", execution.AuthzCodePolicyPathTemplateUnsupported},
		{"/documents/own?x=1", execution.AuthzCodePolicyPathTemplateUnsupported},
		{"/documents/own#frag", execution.AuthzCodePolicyPathTemplateUnsupported},
		{"/documents/../secret", execution.AuthzCodePolicyPathDotSegmentUnsupported},
		{"/documents/%2e%2e/secret", execution.AuthzCodePolicyPathDotSegmentUnsupported},
		{"/documents/<b>", execution.AuthzCodePolicyRequestTargetChanged},
	} {
		mut := strings.Replace(string(base), "/documents/own", tc.path, 1)
		_, err := execution.ParseAuthorizationPolicy([]byte(mut))
		assertAuthzCode(t, err, tc.code, tc.path)
	}

	// Reserved header collision and invalid header_name for credential_kind.
	for _, header := range []string{"Authorization", "Cookie", "Host", "Content-Type"} {
		mut := strings.Replace(string(base), `"X-API-Key"`, fmt.Sprintf("%q", header), 1)
		_, err := execution.ParseAuthorizationPolicy([]byte(mut))
		assertAuthzCode(t, err, execution.AuthzCodePolicySchemaInvalid, header)
	}
	bearerWrongHeader := strings.Replace(string(base), `"api_key_header"`, `"bearer"`, 1)
	_, err := execution.ParseAuthorizationPolicy([]byte(bearerWrongHeader))
	assertAuthzCode(t, err, execution.AuthzCodePolicySchemaInvalid)

	// Invalid expiry format.
	badExpiry := validAuthzPolicyJSON(t, c, "2026-12-03T12:00:00+09:00")
	_, err = execution.ParseAuthorizationPolicy(badExpiry)
	assertAuthzCode(t, err, execution.AuthzCodePolicyExpiryInvalid, "+09:00")

	// Duplicate JSON keys rejected by strictjson.
	dupKey := `{"schema_version":1,"schema_version":1,"policy_type":"authorization_execution"}`
	_, err = execution.ParseAuthorizationPolicy([]byte(dupKey))
	assertAuthzCode(t, err, execution.AuthzCodePolicySchemaInvalid)

	// Oversized (> 256 KiB) and empty sources rejected.
	_, err = execution.ParseAuthorizationPolicy(nil)
	assertAuthzCode(t, err, execution.AuthzCodePolicySourceInvalid)
	oversized := make([]byte, 262_145)
	for i := range oversized {
		oversized[i] = ' '
	}
	_, err = execution.ParseAuthorizationPolicy(oversized)
	assertAuthzCode(t, err, execution.AuthzCodePolicySourceInvalid)
}

func TestLoadAuthorizationPolicySourcePrecedenceAndFileBoundary(t *testing.T) {
	c := mustParseAuthzCase(t, loopbackAuthzCaseTOML)
	validJSON := string(validAuthzPolicyJSON(t, c, ""))

	dir := t.TempDir()
	filePath := filepath.Join(dir, "authz-policy.json")
	if err := os.WriteFile(filePath, []byte(validJSON), 0600); err != nil {
		t.Fatalf("write policy file: %v", err)
	}

	envOf := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	// Inline-only succeeds.
	if _, err := execution.LoadAuthorizationPolicy(envOf(map[string]string{
		execution.EnvAuthorizationPolicyJSON: validJSON,
	})); err != nil {
		t.Fatalf("inline-only: %v", err)
	}

	// File-only succeeds on platforms supported by policyfile, and fails closed
	// with AuthzCodePolicyUnreadable on unsupported OSes (e.g. FreeBSD).
	policyfileSupported := runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	_, err := execution.LoadAuthorizationPolicy(envOf(map[string]string{
		execution.EnvAuthorizationPolicyFile: filePath,
	}))
	if policyfileSupported {
		if err != nil {
			t.Fatalf("file-only: %v", err)
		}
	} else {
		assertAuthzCode(t, err, execution.AuthzCodePolicyUnreadable, filePath)
	}

	// Both set: valid inline wins even when file path is invalid.
	if _, err := execution.LoadAuthorizationPolicy(envOf(map[string]string{
		execution.EnvAuthorizationPolicyJSON: validJSON,
		execution.EnvAuthorizationPolicyFile: filepath.Join(dir, "does-not-exist.json"),
	})); err != nil {
		t.Fatalf("both set (valid inline): %v", err)
	}

	// Both set: invalid inline does NOT fall back to valid file.
	_, err = execution.LoadAuthorizationPolicy(envOf(map[string]string{
		execution.EnvAuthorizationPolicyJSON: `{"invalid":true}`,
		execution.EnvAuthorizationPolicyFile: filePath,
	}))
	assertAuthzCode(t, err, execution.AuthzCodePolicySchemaInvalid)

	// Empty inline does NOT fall back to valid file.
	_, err = execution.LoadAuthorizationPolicy(envOf(map[string]string{
		execution.EnvAuthorizationPolicyJSON: "",
		execution.EnvAuthorizationPolicyFile: filePath,
	}))
	assertAuthzCode(t, err, execution.AuthzCodePolicySourceInvalid)

	// Missing configuration fails closed.
	_, err = execution.LoadAuthorizationPolicy(envOf(map[string]string{}))
	assertAuthzCode(t, err, execution.AuthzCodePolicyRequired)

	// Symlink file is rejected without leaking path.
	t.Run("rejects symlink policy file", func(t *testing.T) {
		linkPath := filepath.Join(dir, "symlink-policy-canary.json")
		if err := os.Symlink(filePath, linkPath); err != nil {
			const errorPrivilegeNotHeld = syscall.Errno(1314)
			if runtime.GOOS == "windows" && errors.Is(err, errorPrivilegeNotHeld) {
				t.Skip("Windows runner lacks the privilege to create a symlink")
			}
			t.Fatalf("symlink: %v", err)
		}
		_, err := execution.LoadAuthorizationPolicy(envOf(map[string]string{
			execution.EnvAuthorizationPolicyFile: linkPath,
		}))
		assertAuthzCode(t, err, execution.AuthzCodePolicyUnreadable, "symlink-policy-canary.json")
	})
}

func TestCrossLoadingSQLiAndAuthorizationPoliciesRejected(t *testing.T) {
	c := mustParseAuthzCase(t, loopbackAuthzCaseTOML)
	authzJSON := validAuthzPolicyJSON(t, c, "")

	sqliJSON := []byte(`{
		"schema_version": 1,
		"policy_type": "post_json_execution",
		"identities": [{
			"identity_id": "reader",
			"credential_kind": "bearer",
			"env_var": "VINTAR_SQLI_TOKEN",
			"header_name": "Authorization"
		}],
		"approvals": [{
			"case_id": "case-1",
			"identity_id": "reader",
			"credential_kind": "bearer",
			"credential_env_var": "VINTAR_SQLI_TOKEN",
			"method": "GET",
			"path": "/search",
			"origin": "http://127.0.0.1:8080",
			"allowed_environment_classes": ["ci-isolated"]
		}],
		"limits": {
			"max_requests": 10,
			"max_requests_per_second": 2,
			"max_timeout_seconds": 5,
			"max_response_size": 65536,
			"max_time_execution_seconds": 30
		}
	}`)

	// Sanity check: SQLi parser accepts SQLi policy, rejects authorization policy.
	if _, err := execution.ParseRuntimePolicy(sqliJSON); err != nil {
		t.Fatalf("ParseRuntimePolicy rejected valid SQLi policy: %v", err)
	}
	if _, err := execution.ParseRuntimePolicy(authzJSON); err == nil {
		t.Fatal("ParseRuntimePolicy unexpectedly accepted authorization policy")
	}

	// Authorization parser rejects SQLi policy.
	_, err := execution.ParseAuthorizationPolicy(sqliJSON)
	assertAuthzCode(t, err, execution.AuthzCodePolicySchemaInvalid)

	// Environment variable separation: neither loader reads the other's env vars.
	onlySQLiEnv := func(k string) (string, bool) {
		if k == "VINTAR_RUNTIME_POLICY_JSON" {
			return string(sqliJSON), true
		}
		return "", false
	}
	_, err = execution.LoadAuthorizationPolicy(onlySQLiEnv)
	assertAuthzCode(t, err, execution.AuthzCodePolicyRequired)

	onlyAuthzEnv := func(k string) (string, bool) {
		if k == execution.EnvAuthorizationPolicyJSON {
			return string(authzJSON), true
		}
		return "", false
	}
	if _, err := execution.LoadRuntimePolicy(onlyAuthzEnv); err == nil {
		t.Fatal("LoadRuntimePolicy unexpectedly loaded VINTAR_AUTHORIZATION_POLICY_JSON")
	}
}

func TestCredentialResolutionErrorsRedactSecretCanaries(t *testing.T) {
	c := mustParseAuthzCase(t, loopbackAuthzCaseTOML)
	p, err := execution.ParseAuthorizationPolicy(validAuthzPolicyJSON(t, c, ""))
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	// Missing credential env var -> AuthzCodeAuthMaterialUnavailable, no env var leaked.
	_, _, err = execution.PrepareAuthorizationCredentials(c, p, now, func(string) (string, bool) {
		return "", false
	})
	assertAuthzCode(t, err, execution.AuthzCodeAuthMaterialUnavailable, "VINTAR_TEST_AUTHZ_KEY_CANARY")

	// Invalid credential value (leading whitespace) -> AuthzCodeAuthConfigInvalid, secret not leaked.
	const badSecret = "  secret-with-spaces-canary  "
	_, _, err = execution.PrepareAuthorizationCredentials(c, p, now, func(string) (string, bool) {
		return badSecret, true
	})
	assertAuthzCode(t, err, execution.AuthzCodeAuthConfigInvalid, "secret-with-spaces-canary", "VINTAR_TEST_AUTHZ_KEY_CANARY")
}

func TestUnauthenticatedOnlyPlanReservesAuthorizationHeader(t *testing.T) {
	const anonCaseTOML = `
version = 1
id = "public-only-case"
type = "authorization.access"
category = "unauthenticated_access"
environment_class = "ci-isolated"

[[identities]]
id = "public-user"
label = "public-user"
authentication = "none"

[[operations]]
id = "public-control"
identity_id = "public-user"
resource_id = "health"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "http://127.0.0.1:8080/health"
allowed_origin = "http://127.0.0.1:8080"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true
`
	c := mustParseAuthzCase(t, anonCaseTOML)
	policyJSON := fmt.Sprintf(`{
		"schema_version": 1,
		"policy_type": "authorization_execution",
		"identities": [{"identity_id": "public-user", "authentication": "none"}],
		"approvals": [{
			"case_id": "public-only-case",
			"case_sha256": %q,
			"origin": "http://127.0.0.1:8080",
			"environment_class": "ci-isolated",
			"operations": [{
				"operation_id": "public-control",
				"identity_id": "public-user",
				"method": "GET",
				"path": "/health",
				"expected": "allow"
			}]
		}],
		"limits": {
			"max_requests": 5,
			"max_requests_per_second": 2.0,
			"max_timeout_seconds": 5.0,
			"max_response_size": 65536
		}
	}`, c.SHA256())

	p, err := execution.ParseAuthorizationPolicy([]byte(policyJSON))
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}
	plan, err := execution.PreflightAuthorizationCase(c, p, time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("PreflightAuthorizationCase: %v", err)
	}
	err = plan.CheckHeaders(map[string]string{"Authorization": "Bearer leaked-client-default"})
	assertAuthzCode(t, err, execution.AuthzCodeAuthCollision, "leaked-client-default")
	err = plan.CheckHeaders(map[string]string{"Host": "127.0.0.1:8080"})
	assertAuthzCode(t, err, execution.AuthzCodeAuthCollision)
}

func TestResolveCredentialsRechecksExpiryBeforeAnyLookup(t *testing.T) {
	c := mustParseAuthzCase(t, loopbackAuthzCaseTOML)
	preflightTime := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	// Planned duration is 16s + 60s margin = 76s. Valid at preflightTime (expiry at +80s).
	expiry := preflightTime.Add(80 * time.Second).Format(time.RFC3339)

	p, err := execution.ParseAuthorizationPolicy(validAuthzPolicyJSON(t, c, expiry))
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}
	plan, err := execution.PreflightAuthorizationCase(c, p, preflightTime)
	if err != nil {
		t.Fatalf("PreflightAuthorizationCase: %v", err)
	}

	// Later (at +5s), only 75s remain (< 76s required): ResolveCredentials must fail without calling lookup.
	lookupCalls := 0
	_, err = plan.ResolveCredentials(preflightTime.Add(5*time.Second), func(string) (string, bool) {
		lookupCalls++
		return "secret-canary-must-not-be-read", true
	})
	assertAuthzCode(t, err, execution.AuthzCodeAuthMaterialExpired, "secret-canary-must-not-be-read")
	if lookupCalls != 0 {
		t.Fatalf("lookupCalls = %d after expiry; want 0", lookupCalls)
	}
}

func TestPreflightRetainsApprovedOriginPerOperationAcrossPorts(t *testing.T) {
	const multiOriginCaseTOML = `
version = 1
id = "multi-port-case"
type = "authorization.access"
category = "tenant_isolation"
environment_class = "ci-isolated"

[[identities]]
id = "public-user"
label = "public-user"
authentication = "none"

[[operations]]
id = "port-8080-control"
identity_id = "public-user"
resource_id = "health-a"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "http://127.0.0.1:8080/health"
allowed_origin = "http://127.0.0.1:8080"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true

[[operations]]
id = "port-8081-control"
identity_id = "public-user"
resource_id = "health-b"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "http://127.0.0.1:8081/health"
allowed_origin = "http://127.0.0.1:8081"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true
`
	c := mustParseAuthzCase(t, multiOriginCaseTOML)
	policyJSON := fmt.Sprintf(`{
		"schema_version": 1,
		"policy_type": "authorization_execution",
		"identities": [{"identity_id": "public-user", "authentication": "none"}],
		"approvals": [
			{
				"case_id": "multi-port-case",
				"case_sha256": %q,
				"origin": "http://127.0.0.1:8080",
				"environment_class": "ci-isolated",
				"operations": [{
					"operation_id": "port-8080-control",
					"identity_id": "public-user",
					"method": "GET",
					"path": "/health",
					"expected": "allow"
				}]
			},
			{
				"case_id": "multi-port-case",
				"case_sha256": %q,
				"origin": "http://127.0.0.1:8081",
				"environment_class": "ci-isolated",
				"operations": [{
					"operation_id": "port-8081-control",
					"identity_id": "public-user",
					"method": "GET",
					"path": "/health",
					"expected": "allow"
				}]
			}
		],
		"limits": {
			"max_requests": 5,
			"max_requests_per_second": 2.0,
			"max_timeout_seconds": 5.0,
			"max_response_size": 65536
		}
	}`, c.SHA256(), c.SHA256())

	p, err := execution.ParseAuthorizationPolicy([]byte(policyJSON))
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}
	plan, err := execution.PreflightAuthorizationCase(c, p, time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("PreflightAuthorizationCase: %v", err)
	}

	origin8080, err := execution.ParseLoopbackOrigin("http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("ParseLoopbackOrigin 8080: %v", err)
	}
	origin8081, err := execution.ParseLoopbackOrigin("http://127.0.0.1:8081")
	if err != nil {
		t.Fatalf("ParseLoopbackOrigin 8081: %v", err)
	}

	ops := plan.Identities()[0].Operations()
	if len(ops) != 2 {
		t.Fatalf("len(ops) = %d; want 2", len(ops))
	}
	if ops[0].OperationID() != "port-8080-control" || ops[0].Origin() != origin8080 {
		t.Fatalf("op[0] = (%q, %+v); want (port-8080-control, 8080)", ops[0].OperationID(), ops[0].Origin())
	}
	if ops[1].OperationID() != "port-8081-control" || ops[1].Origin() != origin8081 {
		t.Fatalf("op[1] = (%q, %+v); want (port-8081-control, 8081)", ops[1].OperationID(), ops[1].Origin())
	}
}

func TestZeroValuePreflightPlanFailsClosed(t *testing.T) {
	var zero execution.AuthorizationPreflightPlan
	err := zero.CheckHeaders(map[string]string{"Host": "127.0.0.1:8080", "Authorization": "Bearer leaked"})
	assertAuthzCode(t, err, execution.AuthzCodeAuthCollision, "leaked")

	lookupCalls := 0
	_, err = zero.ResolveCredentials(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC), func(string) (string, bool) {
		lookupCalls++
		return "secret-canary", true
	})
	assertAuthzCode(t, err, execution.AuthzCodeApprovalMismatch, "secret-canary")
	if lookupCalls != 0 {
		t.Fatalf("lookupCalls = %d on zero-value plan; want 0", lookupCalls)
	}
}

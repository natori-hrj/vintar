package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
)

const authorizationReportSchema = "authorization-report-v1.schema.json"

func buildAcceptanceAuthzRunResult(t *testing.T, caseID string, reasons [3]authorization.Reason, reqUsed int) authorization.RunResult {
	t.Helper()
	src := strings.Replace(authorizationCaseFixture, `id = "tenant-document-read"`, fmt.Sprintf(`id = %q`, caseID), 1)
	c, err := authorization.Parse([]byte(src))
	if err != nil {
		t.Fatalf("authorization.Parse(%s): %v", caseID, err)
	}
	ops := c.Operations()
	results := make([]authorization.OperationResult, 0, len(ops))
	for i, op := range ops {
		r, err := authorization.NewOperationResult(op, reasons[i])
		if err != nil {
			t.Fatalf("NewOperationResult(%s): %v", op.ID(), err)
		}
		results = append(results, r)
	}
	return authorization.NewRunResult(c.ID(), results, reqUsed)
}

func TestAuthorizationReportV1GoldenAndSchemaConformance(t *testing.T) {
	root := repoRoot(t)
	schemas := compilePublishedSchemas(t, root, authorizationReportSchema, batchSchema)
	authzSchema := schemas[authorizationReportSchema]
	sqliBatchSchema := schemas[batchSchema]

	passRun := buildAcceptanceAuthzRunResult(t, "tenant-document-read", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	failRun := buildAcceptanceAuthzRunResult(t, "tenant-document-read", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedSuccess,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	incRun := buildAcceptanceAuthzRunResult(t, "tenant-document-read", [3]authorization.Reason{
		authorization.ReasonPositiveControlFailed,
		authorization.ReasonPositiveControlFailed,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 2)

	mixedPass := buildAcceptanceAuthzRunResult(t, "case-pass", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	mixedFail := buildAcceptanceAuthzRunResult(t, "case-fail", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonProtectedMarkerPresent,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	mixedInc := buildAcceptanceAuthzRunResult(t, "case-inconclusive", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonMediaTypeMismatch,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)

	goldens := []struct {
		name     string
		fixture  string
		planned  []string
		executed []authorization.RunResult
		wantExit int
	}{
		{
			name:     "pass",
			fixture:  "internal/acceptance/testdata/authorization-report-v1/pass.json",
			planned:  []string{"tenant-document-read"},
			executed: []authorization.RunResult{passRun},
			wantExit: 0,
		},
		{
			name:     "fail",
			fixture:  "internal/acceptance/testdata/authorization-report-v1/fail.json",
			planned:  []string{"tenant-document-read"},
			executed: []authorization.RunResult{failRun},
			wantExit: 1,
		},
		{
			name:     "inconclusive",
			fixture:  "internal/acceptance/testdata/authorization-report-v1/inconclusive.json",
			planned:  []string{"tenant-document-read"},
			executed: []authorization.RunResult{incRun},
			wantExit: 3,
		},
		{
			name:     "mixed",
			fixture:  "internal/acceptance/testdata/authorization-report-v1/mixed.json",
			planned:  []string{"case-pass", "case-fail", "case-inconclusive", "case-not-run"},
			executed: []authorization.RunResult{mixedPass, mixedFail, mixedInc},
			wantExit: 1,
		},
	}

	for _, tc := range goldens {
		t.Run(tc.name, func(t *testing.T) {
			goldenBytes := readFixture(t, root, tc.fixture)

			// Validate golden against published Authorization Report v1 schema.
			doc := decodeSchemaJSON(t, tc.fixture, goldenBytes)
			if err := authzSchema.Validate(doc); err != nil {
				t.Fatalf("golden %s failed published schema: %v", tc.fixture, err)
			}

			// Cross-family separation: SQLi batch schema must reject Authorization Report v1.
			if err := sqliBatchSchema.Validate(doc); err == nil {
				t.Fatalf("SQLi batch schema accepted Authorization Report v1 golden %s", tc.fixture)
			}

			// Validate golden with Go strict parser and semantic validator.
			parsed, err := report.ParseAuthorizationReport(goldenBytes)
			if err != nil {
				t.Fatalf("ParseAuthorizationReport(%s): %v", tc.fixture, err)
			}
			if err := parsed.ValidateSummary(tc.wantExit); err != nil {
				t.Fatalf("ValidateSummary(%s): %v", tc.fixture, err)
			}

			// Re-project and verify byte-for-byte match with golden.
			gotBytes, gotExit, err := report.MarshalAuthorizationReport(tc.planned, tc.executed, true)
			if err != nil {
				t.Fatalf("MarshalAuthorizationReport(%s): %v", tc.name, err)
			}
			if gotExit != tc.wantExit {
				t.Fatalf("exit = %d; want %d", gotExit, tc.wantExit)
			}
			if !bytes.Equal(gotBytes, goldenBytes) {
				t.Fatalf("projected report differs from golden %s\ngot:\n%s\nwant:\n%s", tc.fixture, gotBytes, goldenBytes)
			}
		})
	}
}

func TestAuthorizationReportV1RejectsOmittedMaterialInSchemaAndValidator(t *testing.T) {
	root := repoRoot(t)
	schemas := compilePublishedSchemas(t, root, authorizationReportSchema)
	authzSchema := schemas[authorizationReportSchema]

	passBytes := readFixture(t, root, "internal/acceptance/testdata/authorization-report-v1/pass.json")

	omittedFields := []string{
		"body",
		"response_body",
		"headers",
		"response_headers",
		"url",
		"target_url",
		"body_digest",
		"digest",
		"credentials",
		"token",
		"cookie",
		"secret",
		"verification",
		"confirmation",
		"decision_facts",
	}

	for _, field := range omittedFields {
		t.Run("operation/"+field, func(t *testing.T) {
			var raw map[string]any
			if err := json.Unmarshal(passBytes, &raw); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			ops := raw["cases"].([]any)[0].(map[string]any)["operations"].([]any)
			ops[0].(map[string]any)[field] = "sensitive-value"
			mutated, err := json.Marshal(raw)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if err := authzSchema.Validate(decodeSchemaJSON(t, field, mutated)); err == nil {
				t.Fatalf("published schema accepted omitted-material field %q", field)
			}
			if _, err := report.ParseAuthorizationReport(mutated); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted omitted-material field %q", field)
			}
		})
	}
}

func TestAuthorizationReportV1LoopbackRunnerProjection(t *testing.T) {
	root := repoRoot(t)
	schemas := compilePublishedSchemas(t, root, authorizationReportSchema)
	authzSchema := schemas[authorizationReportSchema]

	const bodyCanary = "SENSITIVE_BODY_CANARY_98765"
	const tokenCanary = "SENSITIVE_TOKEN_CANARY_54321"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/documents/own":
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

	caseSrc := strings.ReplaceAll(authorizationCaseFixture, "https://placeholder.invalid", srv.URL)
	c, err := authorization.Parse([]byte(caseSrc))
	if err != nil {
		t.Fatalf("authorization.Parse: %v", err)
	}
	policyDoc := map[string]any{
		"schema_version": 1,
		"policy_type":    "authorization_execution",
		"identities": []any{
			map[string]any{
				"identity_id":     "tenant-a-reader",
				"authentication":  "required",
				"credential_kind": "bearer",
				"env_var":         "VINTAR_ACC_TOKEN_A",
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
			"max_requests_per_second": 10.0,
			"max_timeout_seconds":     5.0,
			"max_response_size":       4096,
		},
	}
	policyRaw, err := json.Marshal(policyDoc)
	if err != nil {
		t.Fatalf("json.Marshal policy: %v", err)
	}
	p, err := execution.ParseAuthorizationPolicy(policyRaw)
	if err != nil {
		t.Fatalf("ParseAuthorizationPolicy: %v", err)
	}

	runRes, err := execution.RunAuthorizationCase(t.Context(), c, p, time.Now().UTC(), func(string) (string, bool) {
		return tokenCanary, true
	})
	if err != nil {
		t.Fatalf("RunAuthorizationCase: %v", err)
	}

	wire, exit, err := report.MarshalAuthorizationReport([]string{c.ID()}, []authorization.RunResult{runRes}, false)
	if err != nil {
		t.Fatalf("MarshalAuthorizationReport: %v", err)
	}
	if exit != 0 {
		t.Fatalf("exit = %d; want 0", exit)
	}
	for _, forbidden := range []string{bodyCanary, tokenCanary, srv.URL, "/documents/own", "/documents/other", "Authorization"} {
		if strings.Contains(string(wire), forbidden) {
			t.Fatalf("serialized report leaked %q", forbidden)
		}
	}
	if err := authzSchema.Validate(decodeSchemaJSON(t, "loopback-report", wire)); err != nil {
		t.Fatalf("loopback report failed published schema: %v", err)
	}
	parsed, err := report.ParseAuthorizationReport(wire)
	if err != nil {
		t.Fatalf("ParseAuthorizationReport: %v", err)
	}
	if err := parsed.ValidateSummary(exit); err != nil {
		t.Fatalf("ValidateSummary: %v", err)
	}
}

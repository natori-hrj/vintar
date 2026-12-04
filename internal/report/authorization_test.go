package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/authorization"
)

const authzReportTestCaseTOML = `
version = 1
id = %q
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
url = "https://placeholder.invalid/documents/own"
allowed_origin = "https://placeholder.invalid"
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
url = "https://placeholder.invalid/documents/other"
allowed_origin = "https://placeholder.invalid"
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
url = "https://placeholder.invalid/health"
allowed_origin = "https://placeholder.invalid"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true
`

func mustBuildAuthzRunResult(t *testing.T, caseID string, reasons [3]authorization.Reason, reqUsed int) authorization.RunResult {
	t.Helper()
	c, err := authorization.Parse([]byte(fmt.Sprintf(authzReportTestCaseTOML, caseID)))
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

func TestMarshalAndParseAuthorizationReportStatuses(t *testing.T) {
	passRun := mustBuildAuthzRunResult(t, "case-pass", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	failRun := mustBuildAuthzRunResult(t, "case-fail", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedSuccess,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	incRun := mustBuildAuthzRunResult(t, "case-inconclusive", [3]authorization.Reason{
		authorization.ReasonPositiveControlFailed,
		authorization.ReasonPositiveControlFailed,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 2)

	tests := []struct {
		name         string
		planned      []string
		executed     []authorization.RunResult
		wantStatus   Status
		wantExit     int
		wantComplete bool
		wantCounts   Counts
		wantRequests int64
	}{
		{
			name:         "pass run",
			planned:      []string{"case-pass"},
			executed:     []authorization.RunResult{passRun},
			wantStatus:   Pass,
			wantExit:     0,
			wantComplete: true,
			wantCounts:   Counts{Pass: 1},
			wantRequests: 3,
		},
		{
			name:         "fail run",
			planned:      []string{"case-fail"},
			executed:     []authorization.RunResult{failRun},
			wantStatus:   Fail,
			wantExit:     1,
			wantComplete: true,
			wantCounts:   Counts{Fail: 1},
			wantRequests: 3,
		},
		{
			name:         "inconclusive run",
			planned:      []string{"case-inconclusive"},
			executed:     []authorization.RunResult{incRun},
			wantStatus:   Inconclusive,
			wantExit:     3,
			wantComplete: true,
			wantCounts:   Counts{Inconclusive: 1},
			wantRequests: 2,
		},
		{
			name:         "pass with not_run is inconclusive exit 3",
			planned:      []string{"case-pass", "case-not-run"},
			executed:     []authorization.RunResult{passRun},
			wantStatus:   Inconclusive,
			wantExit:     3,
			wantComplete: false,
			wantCounts:   Counts{Pass: 1, NotRun: 1},
			wantRequests: 3,
		},
		{
			name:         "mixed run: fail takes precedence over inconclusive and not_run",
			planned:      []string{"case-pass", "case-fail", "case-inconclusive", "case-not-run"},
			executed:     []authorization.RunResult{passRun, failRun, incRun},
			wantStatus:   Fail,
			wantExit:     1,
			wantComplete: false,
			wantCounts:   Counts{Pass: 1, Fail: 1, Inconclusive: 1, NotRun: 1},
			wantRequests: 8,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wire, exit, err := MarshalAuthorizationReport(tc.planned, tc.executed, false)
			if err != nil {
				t.Fatalf("MarshalAuthorizationReport: %v", err)
			}
			if exit != tc.wantExit {
				t.Fatalf("exit = %d; want %d", exit, tc.wantExit)
			}
			if !bytes.HasSuffix(wire, []byte("\n")) {
				t.Fatal("wire output missing trailing newline")
			}

			// Deterministic serialization.
			wire2, exit2, err := MarshalAuthorizationReport(tc.planned, tc.executed, false)
			if err != nil || exit2 != exit || !bytes.Equal(wire, wire2) {
				t.Fatalf("serialization is not deterministic")
			}

			parsed, err := ParseAuthorizationReport(wire)
			if err != nil {
				t.Fatalf("ParseAuthorizationReport: %v", err)
			}
			if err := parsed.ValidateSummary(exit); err != nil {
				t.Fatalf("ValidateSummary: %v", err)
			}
			if parsed.Status != tc.wantStatus || parsed.Complete != tc.wantComplete ||
				parsed.Counts != tc.wantCounts || parsed.RequestsUsed != tc.wantRequests {
				t.Fatalf("parsed summary = (%s, complete=%v, counts=%+v, req=%d); want (%s, complete=%v, counts=%+v, req=%d)",
					parsed.Status, parsed.Complete, parsed.Counts, parsed.RequestsUsed,
					tc.wantStatus, tc.wantComplete, tc.wantCounts, tc.wantRequests)
			}
		})
	}
}

func TestParseAuthorizationReportRejectsOmittedMaterialFields(t *testing.T) {
	passRun := mustBuildAuthzRunResult(t, "case-pass", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	baseWire, _, err := MarshalAuthorizationReport([]string{"case-pass"}, []authorization.RunResult{passRun}, false)
	if err != nil {
		t.Fatalf("MarshalAuthorizationReport: %v", err)
	}

	forbiddenFields := []string{
		"body",
		"response_body",
		"headers",
		"response_headers",
		"url",
		"target_url",
		"body_digest",
		"digest",
		"sha256",
		"credentials",
		"token",
		"authorization",
		"cookie",
		"secret",
		"verification",
		"confirmation",
		"decision_facts",
	}

	for _, field := range forbiddenFields {
		t.Run("root/"+field, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(baseWire, &doc); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			doc[field] = "forbidden-value"
			mutated, _ := json.Marshal(doc)
			if _, err := ParseAuthorizationReport(mutated); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted forbidden root field %q", field)
			}
		})
		t.Run("case/"+field, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(baseWire, &doc); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			cases := doc["cases"].([]any)
			cases[0].(map[string]any)[field] = "forbidden-value"
			mutated, _ := json.Marshal(doc)
			if _, err := ParseAuthorizationReport(mutated); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted forbidden case field %q", field)
			}
		})
		t.Run("operation/"+field, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(baseWire, &doc); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			cases := doc["cases"].([]any)
			ops := cases[0].(map[string]any)["operations"].([]any)
			ops[0].(map[string]any)[field] = "forbidden-value"
			mutated, _ := json.Marshal(doc)
			if _, err := ParseAuthorizationReport(mutated); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted forbidden operation field %q", field)
			}
		})
	}
}

func TestParseAuthorizationReportRejectsSemanticMutations(t *testing.T) {
	passRun := mustBuildAuthzRunResult(t, "case-pass", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	baseWire, _, err := MarshalAuthorizationReport([]string{"case-pass"}, []authorization.RunResult{passRun}, false)
	if err != nil {
		t.Fatalf("MarshalAuthorizationReport: %v", err)
	}

	mutate := func(t *testing.T, fn func(map[string]any)) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(baseWire, &doc); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		fn(doc)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		return out
	}

	mutations := []struct {
		name string
		raw  []byte
	}{
		{
			name: "wrong report_type (sqli regression_batch)",
			raw:  mutate(t, func(d map[string]any) { d["report_type"] = "regression_batch" }),
		},
		{
			name: "wrong schema_version",
			raw:  mutate(t, func(d map[string]any) { d["schema_version"] = 2 }),
		},
		{
			name: "mismatched exit_code",
			raw:  mutate(t, func(d map[string]any) { d["exit_code"] = 1 }),
		},
		{
			name: "mismatched requests_used",
			raw:  mutate(t, func(d map[string]any) { d["requests_used"] = 99 }),
		},
		{
			name: "mismatched complete flag",
			raw:  mutate(t, func(d map[string]any) { d["complete"] = false }),
		},
		{
			name: "mismatched verdict for reason_code",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[0].(map[string]any)
				op["verdict"] = "violation"
			}),
		},
		{
			name: "allow operation with deny reason_code",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[0].(map[string]any)
				op["reason_code"] = "declared_deny_observed_denial"
			}),
		},
		{
			name: "positive control missing positive_control assertion_id",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[0].(map[string]any)
				op["assertion_ids"] = []string{"status_code"}
			}),
		},
		{
			name: "negative operation carrying positive_control assertion_id",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
				op["assertion_ids"] = []string{"positive_control", "status_code"}
			}),
		},
		{
			name: "missing status_code assertion_id",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
				op["assertion_ids"] = []string{"media_type"}
			}),
		},
		{
			name: "deny missing forbidden_json_pointers and allow_empty_body assertion_ids",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
				op["assertion_ids"] = []string{"status_code"}
			}),
		},
		{
			name: "deny with forbidden_json_pointers missing media_type assertion_id",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
				op["assertion_ids"] = []string{"forbidden_json_pointers", "status_code"}
			}),
		},
		{
			name: "positive control recorded as violation declared_allow_observed_deny",
			raw: mutate(t, func(d map[string]any) {
				d["status"] = "fail"
				d["exit_code"] = 1
				d["counts"] = map[string]any{"pass": 0, "fail": 1, "inconclusive": 0, "not_run": 0}
				c := d["cases"].([]any)[0].(map[string]any)
				c["status"] = "fail"
				c["counts"] = map[string]any{"conforms": 2, "violation": 1, "inconclusive": 0}
				op := c["operations"].([]any)[0].(map[string]any)
				op["verdict"] = "violation"
				op["reason_code"] = "declared_allow_observed_deny"
			}),
		},
		{
			name: "deny identity without positive control in case",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
				op["identity_id"] = "uncontrolled-identity"
			}),
		},
		{
			name: "zero requests_used with conforms operations",
			raw: mutate(t, func(d map[string]any) {
				d["requests_used"] = 0
				d["cases"].([]any)[0].(map[string]any)["requests_used"] = 0
			}),
		},
		{
			name: "unknown assertion_id",
			raw: mutate(t, func(d map[string]any) {
				op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
				op["assertion_ids"] = []string{"status_code", "raw_body_regex"}
			}),
		},
		{
			name: "float in integer field",
			raw:  []byte(strings.Replace(string(baseWire), `"schema_version":1`, `"schema_version":1.0`, 1)),
		},
		{
			name: "duplicate JSON key",
			raw:  []byte(strings.Replace(string(baseWire), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1)),
		},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAuthorizationReport(tc.raw); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted invalid mutation %q", tc.name)
			}
		})
	}

	// Verify positive_control_failed request-count bounds depend on expected=deny vs expected=allow.
	incRun := mustBuildAuthzRunResult(t, "case-inc", [3]authorization.Reason{
		authorization.ReasonPositiveControlFailed,
		authorization.ReasonPositiveControlFailed,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 2)
	incWire, _, err := MarshalAuthorizationReport([]string{"case-inc"}, []authorization.RunResult{incRun}, false)
	if err != nil {
		t.Fatalf("MarshalAuthorizationReport(inc): %v", err)
	}
	mutateInc := func(t *testing.T, fn func(map[string]any)) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(incWire, &doc); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		fn(doc)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		return out
	}
	t.Run("skipped deny with positive_control_failed cannot count as sent request", func(t *testing.T) {
		raw := mutateInc(t, func(d map[string]any) {
			d["requests_used"] = 3
			d["cases"].([]any)[0].(map[string]any)["requests_used"] = 3
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted requests_used=3 when deny was skipped")
		}
	})
	t.Run("allow cell with positive_control_failed must count as sent request", func(t *testing.T) {
		raw := mutateInc(t, func(d map[string]any) {
			op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
			op["expected"] = "allow"
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted requests_used=2 when allow cell was dispatched")
		}
	})
	t.Run("deny with protected_marker_present requires forbidden_json_pointers assertion_id", func(t *testing.T) {
		raw := mutate(t, func(d map[string]any) {
			d["status"] = "fail"
			d["exit_code"] = 1
			d["counts"] = map[string]any{"pass": 0, "fail": 1, "inconclusive": 0, "not_run": 0}
			c := d["cases"].([]any)[0].(map[string]any)
			c["status"] = "fail"
			c["counts"] = map[string]any{"conforms": 2, "violation": 1, "inconclusive": 0}
			op := c["operations"].([]any)[1].(map[string]any)
			op["verdict"] = "violation"
			op["reason_code"] = "protected_marker_present"
			op["assertion_ids"] = []string{"allow_empty_body", "status_code"}
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted protected_marker_present without forbidden_json_pointers")
		}
	})
	t.Run("deny positive_control_failed requires failed positive control for same identity", func(t *testing.T) {
		raw := mutateInc(t, func(d map[string]any) {
			c := d["cases"].([]any)[0].(map[string]any)
			c["counts"] = map[string]any{"conforms": 2, "violation": 0, "inconclusive": 1}
			op := c["operations"].([]any)[0].(map[string]any)
			op["verdict"] = "conforms"
			op["reason_code"] = "declared_allow_observed_success"
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted positive_control_failed deny when positive control conformed")
		}
	})
	t.Run("all execution_deadline_exceeded allows at most one sent request", func(t *testing.T) {
		makeDeadline := func(reqUsed int) []byte {
			return mutateInc(t, func(d map[string]any) {
				d["requests_used"] = reqUsed
				c := d["cases"].([]any)[0].(map[string]any)
				c["requests_used"] = reqUsed
				c["counts"] = map[string]any{"conforms": 0, "violation": 0, "inconclusive": 3}
				for _, elem := range c["operations"].([]any) {
					op := elem.(map[string]any)
					op["verdict"] = "inconclusive"
					op["reason_code"] = "execution_deadline_exceeded"
				}
			})
		}
		if _, err := ParseAuthorizationReport(makeDeadline(3)); err == nil {
			t.Fatal("ParseAuthorizationReport accepted requests_used=3 for all execution_deadline_exceeded")
		}
		if _, err := ParseAuthorizationReport(makeDeadline(2)); err == nil {
			t.Fatal("ParseAuthorizationReport accepted requests_used=2 for all execution_deadline_exceeded")
		}
		if _, err := ParseAuthorizationReport(makeDeadline(1)); err != nil {
			t.Fatalf("ParseAuthorizationReport rejected valid requests_used=1 for all execution_deadline_exceeded: %v", err)
		}
		if _, err := ParseAuthorizationReport(makeDeadline(0)); err != nil {
			t.Fatalf("ParseAuthorizationReport rejected valid requests_used=0 for all execution_deadline_exceeded: %v", err)
		}
	})
	t.Run("deny with allow_empty_body and required_json_pointers without forbidden_json_pointers cannot conform", func(t *testing.T) {
		raw := mutate(t, func(d map[string]any) {
			op := d["cases"].([]any)[0].(map[string]any)["operations"].([]any)[1].(map[string]any)
			op["assertion_ids"] = []string{"allow_empty_body", "media_type", "required_json_pointers", "status_code"}
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted unsatisfiable deny declared_deny_observed_denial")
		}
	})
	t.Run("stop reason must propagate to all subsequent operations", func(t *testing.T) {
		for _, stop := range []string{"execution_deadline_exceeded", "request_budget_exhausted"} {
			raw := mutate(t, func(d map[string]any) {
				d["status"] = "fail"
				d["exit_code"] = 1
				d["counts"] = map[string]any{"pass": 0, "fail": 1, "inconclusive": 0, "not_run": 0}
				c := d["cases"].([]any)[0].(map[string]any)
				c["status"] = "fail"
				c["counts"] = map[string]any{"conforms": 1, "violation": 1, "inconclusive": 1}
				c["requests_used"] = 2
				d["requests_used"] = 2
				ops := c["operations"].([]any)
				ops[0].(map[string]any)["verdict"] = "inconclusive"
				ops[0].(map[string]any)["reason_code"] = stop
				ops[1].(map[string]any)["verdict"] = "violation"
				ops[1].(map[string]any)["reason_code"] = "declared_deny_observed_success"
			})
			if _, err := ParseAuthorizationReport(raw); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted non-propagated %s", stop)
			}
		}
	})
	t.Run("allow cell after failed positive control cannot report declared_allow_observed_deny violation", func(t *testing.T) {
		raw := mutateInc(t, func(d map[string]any) {
			d["status"] = "fail"
			d["exit_code"] = 1
			d["counts"] = map[string]any{"pass": 0, "fail": 1, "inconclusive": 0, "not_run": 0}
			d["requests_used"] = 3
			c := d["cases"].([]any)[0].(map[string]any)
			c["status"] = "fail"
			c["counts"] = map[string]any{"conforms": 1, "violation": 1, "inconclusive": 1}
			c["requests_used"] = 3
			op := c["operations"].([]any)[1].(map[string]any)
			op["expected"] = "allow"
			op["verdict"] = "violation"
			op["reason_code"] = "declared_allow_observed_deny"
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted declared_allow_observed_deny after failed positive control")
		}
	})
	t.Run("deny cell after failed positive control cannot report server_error with sent request", func(t *testing.T) {
		raw := mutateInc(t, func(d map[string]any) {
			d["requests_used"] = 3
			c := d["cases"].([]any)[0].(map[string]any)
			c["requests_used"] = 3
			op := c["operations"].([]any)[1].(map[string]any)
			op["verdict"] = "inconclusive"
			op["reason_code"] = "server_error"
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted server_error on skipped deny cell after failed positive control")
		}
	})
	t.Run("deny cell after failed positive control cannot initiate execution stop reason", func(t *testing.T) {
		for _, stop := range []string{"execution_deadline_exceeded", "request_budget_exhausted"} {
			raw := mutateInc(t, func(d map[string]any) {
				reqUsed := 1
				if stop == "execution_deadline_exceeded" {
					reqUsed = 2
				}
				d["requests_used"] = reqUsed
				c := d["cases"].([]any)[0].(map[string]any)
				c["requests_used"] = reqUsed
				c["counts"] = map[string]any{"conforms": 0, "violation": 0, "inconclusive": 3}
				ops := c["operations"].([]any)
				// ops[0] is failed positive control, ops[1] is skipped deny, ops[2] is public control
				ops[1].(map[string]any)["reason_code"] = stop
				ops[2].(map[string]any)["verdict"] = "inconclusive"
				ops[2].(map[string]any)["reason_code"] = stop
			})
			if _, err := ParseAuthorizationReport(raw); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted skipped deny initiating %s", stop)
			}
		}
	})
	t.Run("skipped deny cannot precede its identity's failed positive control", func(t *testing.T) {
		raw := mutateInc(t, func(d map[string]any) {
			c := d["cases"].([]any)[0].(map[string]any)
			ops := c["operations"].([]any)
			ops[0], ops[1] = ops[1], ops[0]
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted skipped deny preceding failed positive control")
		}
	})
	t.Run("deny violation cannot precede its identity's failed positive control", func(t *testing.T) {
		raw := mutateInc(t, func(d map[string]any) {
			d["status"] = "fail"
			d["exit_code"] = 1
			d["counts"] = map[string]any{"pass": 0, "fail": 1, "inconclusive": 0, "not_run": 0}
			d["requests_used"] = 3
			c := d["cases"].([]any)[0].(map[string]any)
			c["status"] = "fail"
			c["counts"] = map[string]any{"conforms": 1, "violation": 1, "inconclusive": 1}
			c["requests_used"] = 3
			ops := c["operations"].([]any)
			denyOp := ops[1].(map[string]any)
			denyOp["verdict"] = "violation"
			denyOp["reason_code"] = "declared_deny_observed_success"
			ops[0], ops[1] = ops[1], ops[0]
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted deny violation preceding failed positive control")
		}
	})
	t.Run("expected allow operation cannot report authentication_rejected", func(t *testing.T) {
		raw := mutate(t, func(d map[string]any) {
			d["status"] = "inconclusive"
			d["exit_code"] = 3
			d["counts"] = map[string]any{"pass": 0, "fail": 0, "inconclusive": 1, "not_run": 0}
			c := d["cases"].([]any)[0].(map[string]any)
			c["status"] = "inconclusive"
			c["counts"] = map[string]any{"conforms": 2, "violation": 0, "inconclusive": 1}
			op := c["operations"].([]any)[1].(map[string]any)
			op["expected"] = "allow"
			op["verdict"] = "inconclusive"
			op["reason_code"] = "authentication_rejected"
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted authentication_rejected on expected=allow operation")
		}
	})
	t.Run("case with more than 32 distinct identities is rejected", func(t *testing.T) {
		raw := mutate(t, func(d map[string]any) {
			ops := make([]any, 0, 33)
			for i := range 33 {
				ops = append(ops, map[string]any{
					"operation_id":  fmt.Sprintf("op-%02d", i),
					"identity_id":   fmt.Sprintf("id-%02d", i),
					"resource_id":   "health",
					"control":       "positive",
					"expected":      "allow",
					"verdict":       "conforms",
					"reason_code":   "declared_allow_observed_success",
					"assertion_ids": []string{"allow_empty_body", "positive_control", "status_code"},
				})
			}
			d["requests_used"] = 33
			c := d["cases"].([]any)[0].(map[string]any)
			c["requests_used"] = 33
			c["counts"] = map[string]any{"conforms": 33, "violation": 0, "inconclusive": 0}
			c["operations"] = ops
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted case with 33 distinct identities")
		}
	})
	t.Run("allow operation with allow_empty_body and no pointers cannot report assertion_not_evaluable", func(t *testing.T) {
		raw := mutate(t, func(d map[string]any) {
			d["status"] = "inconclusive"
			d["exit_code"] = 3
			d["counts"] = map[string]any{"pass": 0, "fail": 0, "inconclusive": 1, "not_run": 0}
			c := d["cases"].([]any)[0].(map[string]any)
			c["status"] = "inconclusive"
			c["counts"] = map[string]any{"conforms": 2, "violation": 0, "inconclusive": 1}
			op := c["operations"].([]any)[1].(map[string]any)
			op["expected"] = "allow"
			op["verdict"] = "inconclusive"
			op["reason_code"] = "assertion_not_evaluable"
			op["assertion_ids"] = []string{"allow_empty_body", "media_type", "status_code"}
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted assertion_not_evaluable on allow with allow_empty_body and no pointers")
		}
	})
	t.Run("case executed after batch stop reason is rejected by marshal and parser", func(t *testing.T) {
		for _, stop := range []authorization.Reason{
			authorization.ReasonExecutionDeadlineExceeded,
			authorization.ReasonRequestBudgetExhausted,
		} {
			stoppedRun := mustBuildAuthzRunResult(t, "case-stopped", [3]authorization.Reason{
				stop, stop, stop,
			}, 0)
			afterRun := mustBuildAuthzRunResult(t, "case-after", [3]authorization.Reason{
				authorization.ReasonDeclaredAllowObservedSuccess,
				authorization.ReasonDeclaredDenyObservedDenial,
				authorization.ReasonDeclaredAllowObservedSuccess,
			}, 3)
			if _, exit, err := MarshalAuthorizationReport(
				[]string{"case-stopped", "case-after"},
				[]authorization.RunResult{stoppedRun, afterRun},
				false,
			); err == nil || exit != 2 {
				t.Fatalf("MarshalAuthorizationReport accepted case after %s: exit=%d err=%v", stop, exit, err)
			}
			// Build a raw JSON document directly to verify ParseAuthorizationReport also rejects it.
			rep1, _, err := ProjectAuthorizationReport([]string{"case-stopped"}, []authorization.RunResult{stoppedRun})
			if err != nil {
				t.Fatalf("ProjectAuthorizationReport(stopped): %v", err)
			}
			rep2, _, err := ProjectAuthorizationReport([]string{"case-after"}, []authorization.RunResult{afterRun})
			if err != nil {
				t.Fatalf("ProjectAuthorizationReport(after): %v", err)
			}
			combined := AuthorizationReport{
				SchemaVersion: AuthorizationReportVersion,
				ReportType:    AuthorizationReportType,
				Status:        Inconclusive,
				Complete:      true,
				ExitCode:      3,
				PlannedIDs:    []string{"case-stopped", "case-after"},
				ExecutedIDs:   []string{"case-stopped", "case-after"},
				NotRunIDs:     []string{},
				PlannedCount:  2,
				ExecutedCount: 2,
				RequestsUsed:  3,
				Counts:        Counts{Pass: 1, Inconclusive: 1},
				Cases:         []AuthorizationCaseResult{rep1.Cases[0], rep2.Cases[0]},
			}
			rawCombined, err := json.Marshal(combined)
			if err != nil {
				t.Fatalf("json.Marshal combined: %v", err)
			}
			if _, err := ParseAuthorizationReport(rawCombined); err == nil {
				t.Fatalf("ParseAuthorizationReport accepted case after %s", stop)
			}
		}
	})
	t.Run("deny without forbidden_json_pointers cannot report response_parse_failed", func(t *testing.T) {
		raw := mutate(t, func(d map[string]any) {
			d["status"] = "inconclusive"
			d["exit_code"] = 3
			d["counts"] = map[string]any{"pass": 0, "fail": 0, "inconclusive": 1, "not_run": 0}
			c := d["cases"].([]any)[0].(map[string]any)
			c["status"] = "inconclusive"
			c["counts"] = map[string]any{"conforms": 2, "violation": 0, "inconclusive": 1}
			op := c["operations"].([]any)[1].(map[string]any)
			op["verdict"] = "inconclusive"
			op["reason_code"] = "response_parse_failed"
			op["assertion_ids"] = []string{"allow_empty_body", "media_type", "required_json_pointers", "status_code"}
		})
		if _, err := ParseAuthorizationReport(raw); err == nil {
			t.Fatal("ParseAuthorizationReport accepted response_parse_failed for deny without forbidden_json_pointers")
		}
	})
}

func TestMarshalAuthorizationReportRejectsInvalidInputWithoutEcho(t *testing.T) {
	passRun := mustBuildAuthzRunResult(t, "case-pass", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)

	const secretCanary = "SUPER_SECRET_TOKEN_XYZ"
	wire, exit, err := MarshalAuthorizationReport([]string{secretCanary}, []authorization.RunResult{passRun}, false)
	if err == nil || exit != 2 || len(wire) != 0 {
		t.Fatalf("expected invalid input rejection (nil, 2, err); got (%d bytes, %d, %v)", len(wire), exit, err)
	}
	if strings.Contains(err.Error(), secretCanary) {
		t.Fatalf("error message leaked input canary: %v", err)
	}
}

func TestValidateAuthorizationReportRejectsNilNotRunSlice(t *testing.T) {
	passRun := mustBuildAuthzRunResult(t, "case-pass", [3]authorization.Reason{
		authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredAllowObservedSuccess,
	}, 3)
	rep, exit, err := ProjectAuthorizationReport([]string{"case-pass"}, []authorization.RunResult{passRun})
	if err != nil || exit != 0 {
		t.Fatalf("ProjectAuthorizationReport: exit=%d, err=%v", exit, err)
	}
	rep.NotRunIDs = nil
	if err := rep.Validate(); err == nil {
		t.Fatal("Validate accepted nil NotRunIDs")
	}
	if err := rep.ValidateSummary(0); err == nil {
		t.Fatal("ValidateSummary accepted nil NotRunIDs")
	}
}

func TestMarshalAuthorizationReportSizeLimitContract(t *testing.T) {
	buildLargeCase := func(caseID string, opCount int) authorization.RunResult {
		var b strings.Builder
		fmt.Fprintf(&b, "version = 1\nid = %q\ntype = \"authorization.access\"\ncategory = \"tenant_isolation\"\nenvironment_class = \"ci\"\n", caseID)
		b.WriteString("[[identities]]\nid = \"tenant-a\"\nlabel = \"tenant-a\"\nauthentication = \"required\"\n")
		b.WriteString("[[operations]]\nid = \"op-0\"\nidentity_id = \"tenant-a\"\nresource_id = \"res-0\"\ncontrol = \"positive\"\nexpected = \"allow\"\n")
		b.WriteString("[operations.request]\nmethod = \"GET\"\nurl = \"https://placeholder.invalid/0\"\nallowed_origin = \"https://placeholder.invalid\"\n")
		b.WriteString("[operations.assertions]\nstatus_codes = [200]\nmedia_type = \"application/json\"\nrequired_json_pointers = [\"/ok\"]\nforbidden_json_pointers = []\nallow_empty_body = false\n")
		for i := 1; i < opCount; i++ {
			fmt.Fprintf(&b, "[[operations]]\nid = \"op-%d\"\nidentity_id = \"tenant-a\"\nresource_id = \"res-%d\"\ncontrol = \"negative\"\nexpected = \"deny\"\n", i, i)
			fmt.Fprintf(&b, "[operations.request]\nmethod = \"GET\"\nurl = \"https://placeholder.invalid/%d\"\nallowed_origin = \"https://placeholder.invalid\"\n", i)
			b.WriteString("[operations.assertions]\nstatus_codes = [403]\nmedia_type = \"application/json\"\nrequired_json_pointers = []\nforbidden_json_pointers = [\"/secret\"]\nallow_empty_body = false\n")
		}
		c, err := authorization.Parse([]byte(b.String()))
		if err != nil {
			t.Fatalf("authorization.Parse(%s): %v", caseID, err)
		}
		ops := c.Operations()
		res := make([]authorization.OperationResult, 0, len(ops))
		for i, op := range ops {
			reason := authorization.ReasonDeclaredDenyObservedDenial
			if i == 0 {
				reason = authorization.ReasonDeclaredAllowObservedSuccess
			}
			r, err := authorization.NewOperationResult(op, reason)
			if err != nil {
				t.Fatalf("NewOperationResult: %v", err)
			}
			res = append(res, r)
		}
		return authorization.NewRunResult(c.ID(), res, len(res))
	}

	// Within 1 MiB limit: 20 cases x 128 operations (~700 KiB compact) must marshal and round-trip cleanly.
	withinPlanned := make([]string, 20)
	withinRuns := make([]authorization.RunResult, 20)
	for i := range 20 {
		id := fmt.Sprintf("case-%02d", i)
		withinPlanned[i] = id
		withinRuns[i] = buildLargeCase(id, 128)
	}
	wire, exit, err := MarshalAuthorizationReport(withinPlanned, withinRuns, false)
	if err != nil || exit != 0 {
		t.Fatalf("within-limit MarshalAuthorizationReport: exit=%d, err=%v", exit, err)
	}
	if len(wire) > maxAuthzReportBytes {
		t.Fatalf("within-limit report exceeded maxAuthzReportBytes: %d", len(wire))
	}
	parsed, err := ParseAuthorizationReport(wire)
	if err != nil {
		t.Fatalf("within-limit ParseAuthorizationReport failed: %v", err)
	}
	if err := parsed.ValidateSummary(exit); err != nil {
		t.Fatalf("within-limit ValidateSummary failed: %v", err)
	}

	// Over 1 MiB limit: 64 cases x 128 operations (> 2 MiB) must be rejected by MarshalAuthorizationReport.
	overPlanned := make([]string, 64)
	overRuns := make([]authorization.RunResult, 64)
	for i := range 64 {
		id := fmt.Sprintf("case-%02d", i)
		overPlanned[i] = id
		overRuns[i] = buildLargeCase(id, 128)
	}
	overWire, overExit, overErr := MarshalAuthorizationReport(overPlanned, overRuns, false)
	if overErr == nil || overExit != 2 || len(overWire) != 0 {
		t.Fatalf("oversized MarshalAuthorizationReport = (%d bytes, %d, %v); want (0, 2, err)", len(overWire), overExit, overErr)
	}
}

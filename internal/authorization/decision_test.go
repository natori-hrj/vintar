package authorization_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/authorization"
)

func TestAllReasonToVerdictMappings(t *testing.T) {
	want := map[authorization.Reason]authorization.Verdict{
		authorization.ReasonDeclaredAllowObservedSuccess: authorization.VerdictConforms,
		authorization.ReasonDeclaredDenyObservedDenial:   authorization.VerdictConforms,
		authorization.ReasonDeclaredDenyObservedSuccess:  authorization.VerdictViolation,
		authorization.ReasonProtectedMarkerPresent:       authorization.VerdictViolation,
		authorization.ReasonDeclaredAllowObservedDeny:    authorization.VerdictViolation,
		authorization.ReasonAllowAssertionMismatch:       authorization.VerdictViolation,
		authorization.ReasonPositiveControlFailed:        authorization.VerdictInconclusive,
		authorization.ReasonAuthenticationRejected:       authorization.VerdictInconclusive,
		authorization.ReasonRedirectObserved:             authorization.VerdictInconclusive,
		authorization.ReasonServerError:                  authorization.VerdictInconclusive,
		authorization.ReasonRateLimited:                  authorization.VerdictInconclusive,
		authorization.ReasonTransportTimeout:             authorization.VerdictInconclusive,
		authorization.ReasonTransportFailed:              authorization.VerdictInconclusive,
		authorization.ReasonResponseTruncated:            authorization.VerdictInconclusive,
		authorization.ReasonResponseTooLarge:             authorization.VerdictInconclusive,
		authorization.ReasonMediaTypeMismatch:            authorization.VerdictInconclusive,
		authorization.ReasonResponseParseFailed:          authorization.VerdictInconclusive,
		authorization.ReasonAssertionNotEvaluable:        authorization.VerdictInconclusive,
		authorization.ReasonUnexpectedStatus:             authorization.VerdictInconclusive,
		authorization.ReasonRequestBudgetExhausted:       authorization.VerdictInconclusive,
		authorization.ReasonExecutionDeadlineExceeded:    authorization.VerdictInconclusive,
	}

	all := authorization.AllReasons()
	if len(all) != len(want) {
		t.Fatalf("len(AllReasons) = %d; want %d", len(all), len(want))
	}
	for _, reason := range all {
		got, ok := authorization.VerdictForReason(reason)
		if !ok {
			t.Fatalf("missing verdict for reason %q", reason)
		}
		if got != want[reason] {
			t.Fatalf("VerdictForReason(%q) = %q; want %q", reason, got, want[reason])
		}
	}

	if _, ok := authorization.VerdictForReason(authorization.Reason("unknown_reason")); ok {
		t.Fatal("unknown reason must not map to a verdict")
	}

	c, err := authorization.Parse([]byte(validCaseTOML))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if _, err := authorization.NewOperationResult(c.Operations()[0], authorization.Reason("unknown")); err == nil {
		t.Fatal("NewOperationResult accepted unknown reason")
	}

	// Verify RunResult immutability and formatting redaction.
	opRes, err := authorization.NewOperationResult(c.Operations()[0], authorization.ReasonDeclaredAllowObservedSuccess)
	if err != nil {
		t.Fatalf("NewOperationResult: %v", err)
	}
	wantAssertions := []string{
		authorization.AssertionMediaType,
		authorization.AssertionPositiveControl,
		authorization.AssertionRequiredJSONPointers,
		authorization.AssertionStatusCode,
	}
	gotAssertions := opRes.AssertionIDs()
	if strings.Join(gotAssertions, ",") != strings.Join(wantAssertions, ",") {
		t.Fatalf("AssertionIDs = %v; want %v", gotAssertions, wantAssertions)
	}
	gotAssertions[0] = "mutated"
	if opRes.AssertionIDs()[0] != authorization.AssertionMediaType {
		t.Fatal("OperationResult.AssertionIDs was mutated through returned slice")
	}
	runRes := authorization.NewRunResult(c.ID(), []authorization.OperationResult{opRes}, 1)
	ops := runRes.Operations()
	ops[0] = authorization.OperationResult{}
	if runRes.Operations()[0].OperationID() != opRes.OperationID() {
		t.Fatal("RunResult.Operations was mutated through returned slice")
	}
	for _, v := range []any{opRes, runRes} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			out := fmt.Sprintf(verb, v)
			if strings.Contains(out, "tenant-document-read") || strings.Contains(out, "tenant-a-control") {
				t.Fatalf("fmt.Sprintf(%q, %T) leaked field: %s", verb, v, out)
			}
		}
	}
}

func TestEvaluateResponseTable(t *testing.T) {
	c, err := authorization.Parse([]byte(validCaseTOML))
	if err != nil {
		t.Fatalf("Parse validCaseTOML: %v", err)
	}
	allowOp := c.Operations()[0] // 200, application/json, required=["/document"], allow_empty=false
	denyOp := c.Operations()[1]  // 403/404, application/json, forbidden=["/document"], allow_empty=false
	pubOp := c.Operations()[2]   // 200, no media_type, no pointers, allow_empty=true

	emptyDenyCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		"forbidden_json_pointers = [\"/document\"]\nallow_empty_body = false",
		"forbidden_json_pointers = []\nallow_empty_body = true",
		1,
	)))
	if err != nil {
		t.Fatalf("Parse emptyDenyCase: %v", err)
	}
	emptyDenyOp := emptyDenyCase.Operations()[1] // 403/404, application/json, no pointers, allow_empty=true

	escapedPtrCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		`required_json_pointers = ["/document"]`,
		`required_json_pointers = ["/a~1b/c~0d/0"]`,
		1,
	)))
	if err != nil {
		t.Fatalf("Parse escapedPtrCase: %v", err)
	}
	escapedPtrOp := escapedPtrCase.Operations()[0]

	// Deny declaring 302 and 500 must still classify 3xx/5xx as inconclusive.
	deny302500Case, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		"status_codes = [403, 404]",
		"status_codes = [302, 500]",
		1,
	)))
	if err != nil {
		t.Fatalf("Parse deny302500Case: %v", err)
	}
	deny302500Op := deny302500Case.Operations()[1]

	// Positive control declaring non-2xx statuses (401, 403, 404) must still fail.
	posCtrlNon2xxCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		"status_codes = [200]",
		"status_codes = [200, 401, 403, 404]",
		1,
	)))
	if err != nil {
		t.Fatalf("Parse posCtrlNon2xxCase: %v", err)
	}
	posCtrlNon2xxOp := posCtrlNon2xxCase.Operations()[0]

	// Deny with allow_empty_body=true, required=["/error"], forbidden=[].
	denyReqOnlyCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		"required_json_pointers = []\nforbidden_json_pointers = [\"/document\"]\nallow_empty_body = false",
		"required_json_pointers = [\"/error\"]\nforbidden_json_pointers = []\nallow_empty_body = true",
		1,
	)))
	if err != nil {
		t.Fatalf("Parse denyReqOnlyCase: %v", err)
	}
	denyReqOnlyOp := denyReqOnlyCase.Operations()[1]

	// Deny with nested forbidden pointer /items/id to test unevaluable pointer on array/scalar.
	nestedForbCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		`forbidden_json_pointers = ["/document"]`,
		`forbidden_json_pointers = ["/items/id"]`,
		1,
	)))
	if err != nil {
		t.Fatalf("Parse nestedForbCase: %v", err)
	}
	nestedForbOp := nestedForbCase.Operations()[1]

	// Deny with both required_json_pointers=["/error"] and forbidden_json_pointers=["/document"].
	denyReqAndForbCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		"required_json_pointers = []\nforbidden_json_pointers = [\"/document\"]",
		"required_json_pointers = [\"/error\"]\nforbidden_json_pointers = [\"/document\"]",
		1,
	)))
	if err != nil {
		t.Fatalf("Parse denyReqAndForbCase: %v", err)
	}
	denyReqAndForbOp := denyReqAndForbCase.Operations()[1]

	// Allow with both required_json_pointers=["/document"] and forbidden_json_pointers=["/secret"].
	allowReqAndForbCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		"required_json_pointers = [\"/document\"]\nforbidden_json_pointers = []",
		"required_json_pointers = [\"/document\"]\nforbidden_json_pointers = [\"/secret\"]",
		1,
	)))
	if err != nil {
		t.Fatalf("Parse allowReqAndForbCase: %v", err)
	}
	allowReqAndForbOp := allowReqAndForbCase.Operations()[0]

	// Deny with huge out-of-range array index forbidden pointer /items/9223372036854775808.
	hugeIndexForbCase, err := authorization.Parse([]byte(strings.Replace(
		validCaseTOML,
		`forbidden_json_pointers = ["/document"]`,
		`forbidden_json_pointers = ["/items/9223372036854775808"]`,
		1,
	)))
	if err != nil {
		t.Fatalf("Parse hugeIndexForbCase: %v", err)
	}
	hugeIndexForbOp := hugeIndexForbCase.Operations()[1]

	tests := []struct {
		name         string
		op           authorization.Operation
		status       int
		contentTypes []string
		body         []byte
		want         authorization.Reason
	}{
		{
			name:         "allow conforms",
			op:           allowOp,
			status:       200,
			contentTypes: []string{"application/json; charset=utf-8"},
			body:         []byte(`{"document":{"id":1}}`),
			want:         authorization.ReasonDeclaredAllowObservedSuccess,
		},
		{
			name:         "deny conforms without protected marker",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"error":"forbidden"}`),
			want:         authorization.ReasonDeclaredDenyObservedDenial,
		},
		{
			name:         "deny observed 2xx success is violation",
			op:           denyOp,
			status:       200,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"document":{"id":2}}`),
			want:         authorization.ReasonDeclaredDenyObservedSuccess,
		},
		{
			name:         "deny 403 with protected marker present is violation",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"error":"denied","document":{"leaked":true}}`),
			want:         authorization.ReasonProtectedMarkerPresent,
		},
		{
			name:         "deny missing required pointer without forbidden marker is assertion_not_evaluable",
			op:           denyReqAndForbOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{}`),
			want:         authorization.ReasonAssertionNotEvaluable,
		},
		{
			name:         "deny with both required missing and forbidden present reports protected_marker_present",
			op:           denyReqAndForbOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"document":{"leaked":true}}`),
			want:         authorization.ReasonProtectedMarkerPresent,
		},
		{
			name:         "deny with required present and forbidden absent conforms",
			op:           denyReqAndForbOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"error":"denied"}`),
			want:         authorization.ReasonDeclaredDenyObservedDenial,
		},
		{
			name:         "unevaluable forbidden pointer on array returns assertion_not_evaluable",
			op:           nestedForbOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"items":[]}`),
			want:         authorization.ReasonAssertionNotEvaluable,
		},
		{
			name:         "unevaluable forbidden pointer on scalar returns assertion_not_evaluable",
			op:           nestedForbOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"items":"not-an-object"}`),
			want:         authorization.ReasonAssertionNotEvaluable,
		},
		{
			name:         "evaluable absent forbidden pointer on object conforms",
			op:           nestedForbOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"items":{}}`),
			want:         authorization.ReasonDeclaredDenyObservedDenial,
		},
		{
			name:         "declared 302 in status_codes is still redirect_observed inconclusive",
			op:           deny302500Op,
			status:       302,
			contentTypes: []string{"application/json"},
			body:         []byte(`{}`),
			want:         authorization.ReasonRedirectObserved,
		},
		{
			name:         "declared 500 in status_codes is still server_error inconclusive",
			op:           deny302500Op,
			status:       500,
			contentTypes: []string{"application/json"},
			body:         []byte(`{}`),
			want:         authorization.ReasonServerError,
		},
		{
			name:         "allow observed 403 is violation",
			op:           allowOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"error":"forbidden"}`),
			want:         authorization.ReasonDeclaredAllowObservedDeny,
		},
		{
			name:         "allow missing required pointer is violation",
			op:           allowOp,
			status:       200,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"other":"value"}`),
			want:         authorization.ReasonAllowAssertionMismatch,
		},
		{
			name:         "allow with required and forbidden pointer present reports allow_assertion_mismatch",
			op:           allowReqAndForbOp,
			status:       200,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"document":{"id":1},"secret":"exposed"}`),
			want:         authorization.ReasonAllowAssertionMismatch,
		},
		{
			name:         "huge out-of-range array index on empty array is absent and conforms",
			op:           hugeIndexForbOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"items":[]}`),
			want:         authorization.ReasonDeclaredDenyObservedDenial,
		},
		{
			name:         "HTML 403 proxy on deny is media_type_mismatch inconclusive",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"text/html; charset=utf-8"},
			body:         []byte(`<html><body>403 Forbidden</body></html>`),
			want:         authorization.ReasonMediaTypeMismatch,
		},
		{
			name:         "conflicting multiple Content-Type headers fail media_type_mismatch",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"application/json", "text/html"},
			body:         []byte(`{"error":"forbidden"}`),
			want:         authorization.ReasonMediaTypeMismatch,
		},
		{
			name:         "conflicting Content-Type combined in single header line fails media_type_mismatch",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"application/json; charset=utf-8, text/html"},
			body:         []byte(`{"error":"forbidden"}`),
			want:         authorization.ReasonMediaTypeMismatch,
		},
		{
			name:         "undeclared empty body on deny is assertion_not_evaluable",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         nil,
			want:         authorization.ReasonAssertionNotEvaluable,
		},
		{
			name:         "positive control declaring 401 still fails with authentication_rejected on 401",
			op:           posCtrlNon2xxOp,
			status:       401,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"document":{"id":1}}`),
			want:         authorization.ReasonAuthenticationRejected,
		},
		{
			name:         "positive control declaring 403 still fails on 403",
			op:           posCtrlNon2xxOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"document":{"id":1}}`),
			want:         authorization.ReasonDeclaredAllowObservedDeny,
		},
		{
			name:         "positive control declaring 404 still fails on 404",
			op:           posCtrlNon2xxOp,
			status:       404,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"document":{"id":1}}`),
			want:         authorization.ReasonDeclaredAllowObservedDeny,
		},
		{
			name:         "explicitly allowed empty body may omit Content-Type",
			op:           emptyDenyOp,
			status:       403,
			contentTypes: nil,
			body:         nil,
			want:         authorization.ReasonDeclaredDenyObservedDenial,
		},
		{
			name:         "allow_empty_body deny with non-empty body and no pointers is assertion_not_evaluable",
			op:           emptyDenyOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"document":1}`),
			want:         authorization.ReasonAssertionNotEvaluable,
		},
		{
			name:         "deny with required pointer only and no forbidden pointers on non-empty body is assertion_not_evaluable",
			op:           denyReqOnlyOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"error":"denied","document":1}`),
			want:         authorization.ReasonAssertionNotEvaluable,
		},
		{
			name:         "explicitly allowed empty body with wrong Content-Type fails media_type_mismatch",
			op:           emptyDenyOp,
			status:       403,
			contentTypes: []string{"text/html"},
			body:         nil,
			want:         authorization.ReasonMediaTypeMismatch,
		},
		{
			name:         "non-empty body missing declared Content-Type fails media_type_mismatch",
			op:           denyOp,
			status:       403,
			contentTypes: nil,
			body:         []byte(`{"error":"forbidden"}`),
			want:         authorization.ReasonMediaTypeMismatch,
		},
		{
			name:         "malformed JSON body fails response_parse_failed",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"error":`),
			want:         authorization.ReasonResponseParseFailed,
		},
		{
			name:         "duplicate JSON keys fail strict parse",
			op:           denyOp,
			status:       403,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"error":"a","error":"b"}`),
			want:         authorization.ReasonResponseParseFailed,
		},
		{
			name:         "RFC 6901 escaped pointer and array index match",
			op:           escapedPtrOp,
			status:       200,
			contentTypes: []string{"application/json"},
			body:         []byte(`{"a/b":{"c~d":["ok"]}}`),
			want:         authorization.ReasonDeclaredAllowObservedSuccess,
		},
		{
			name:         "public allow with empty body conforms",
			op:           pubOp,
			status:       200,
			contentTypes: nil,
			body:         nil,
			want:         authorization.ReasonDeclaredAllowObservedSuccess,
		},
		{
			name:         "3xx redirect on deny",
			op:           denyOp,
			status:       302,
			contentTypes: nil,
			body:         nil,
			want:         authorization.ReasonRedirectObserved,
		},
		{
			name:         "401 on deny maps to authentication_rejected",
			op:           denyOp,
			status:       401,
			contentTypes: nil,
			body:         nil,
			want:         authorization.ReasonAuthenticationRejected,
		},
		{
			name:         "429 maps to rate_limited",
			op:           denyOp,
			status:       429,
			contentTypes: nil,
			body:         nil,
			want:         authorization.ReasonRateLimited,
		},
		{
			name:         "500 maps to server_error",
			op:           denyOp,
			status:       500,
			contentTypes: nil,
			body:         nil,
			want:         authorization.ReasonServerError,
		},
		{
			name:         "418 maps to unexpected_status",
			op:           denyOp,
			status:       418,
			contentTypes: nil,
			body:         nil,
			want:         authorization.ReasonUnexpectedStatus,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := authorization.EvaluateResponse(tc.op, tc.status, tc.contentTypes, tc.body)
			if got != tc.want {
				t.Fatalf("EvaluateResponse = %q; want %q", got, tc.want)
			}
		})
	}
}

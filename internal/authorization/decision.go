package authorization

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"slices"
	"strconv"
	"strings"

	"github.com/natori-hrj/vintar/internal/strictjson"
)

// Verdict is the closed authorization regression outcome, distinct from SQLi verdicts.
type Verdict string

const (
	VerdictConforms     Verdict = "conforms"
	VerdictViolation    Verdict = "violation"
	VerdictInconclusive Verdict = "inconclusive"
)

// Reason is the closed set of authorization evaluation reason codes.
type Reason string

const (
	ReasonDeclaredAllowObservedSuccess Reason = "declared_allow_observed_success"
	ReasonDeclaredDenyObservedDenial   Reason = "declared_deny_observed_denial"
	ReasonDeclaredDenyObservedSuccess  Reason = "declared_deny_observed_success"
	ReasonProtectedMarkerPresent       Reason = "protected_marker_present"
	ReasonDeclaredAllowObservedDeny    Reason = "declared_allow_observed_deny"
	ReasonAllowAssertionMismatch       Reason = "allow_assertion_mismatch"
	ReasonPositiveControlFailed        Reason = "positive_control_failed"
	ReasonAuthenticationRejected       Reason = "authentication_rejected"
	ReasonRedirectObserved             Reason = "redirect_observed"
	ReasonServerError                  Reason = "server_error"
	ReasonRateLimited                  Reason = "rate_limited"
	ReasonTransportTimeout             Reason = "transport_timeout"
	ReasonTransportFailed              Reason = "transport_failed"
	ReasonResponseTruncated            Reason = "response_truncated"
	ReasonResponseTooLarge             Reason = "response_too_large"
	ReasonMediaTypeMismatch            Reason = "media_type_mismatch"
	ReasonResponseParseFailed          Reason = "response_parse_failed"
	ReasonAssertionNotEvaluable        Reason = "assertion_not_evaluable"
	ReasonUnexpectedStatus             Reason = "unexpected_status"
	ReasonRequestBudgetExhausted       Reason = "request_budget_exhausted"
	ReasonExecutionDeadlineExceeded    Reason = "execution_deadline_exceeded"
)

var reasonVerdicts = map[Reason]Verdict{
	ReasonDeclaredAllowObservedSuccess: VerdictConforms,
	ReasonDeclaredDenyObservedDenial:   VerdictConforms,
	ReasonDeclaredDenyObservedSuccess:  VerdictViolation,
	ReasonProtectedMarkerPresent:       VerdictViolation,
	ReasonDeclaredAllowObservedDeny:    VerdictViolation,
	ReasonAllowAssertionMismatch:       VerdictViolation,
	ReasonPositiveControlFailed:        VerdictInconclusive,
	ReasonAuthenticationRejected:       VerdictInconclusive,
	ReasonRedirectObserved:             VerdictInconclusive,
	ReasonServerError:                  VerdictInconclusive,
	ReasonRateLimited:                  VerdictInconclusive,
	ReasonTransportTimeout:             VerdictInconclusive,
	ReasonTransportFailed:              VerdictInconclusive,
	ReasonResponseTruncated:            VerdictInconclusive,
	ReasonResponseTooLarge:             VerdictInconclusive,
	ReasonMediaTypeMismatch:            VerdictInconclusive,
	ReasonResponseParseFailed:          VerdictInconclusive,
	ReasonAssertionNotEvaluable:        VerdictInconclusive,
	ReasonUnexpectedStatus:             VerdictInconclusive,
	ReasonRequestBudgetExhausted:       VerdictInconclusive,
	ReasonExecutionDeadlineExceeded:    VerdictInconclusive,
}

// AllReasons returns a copy of every closed authorization reason code.
func AllReasons() []Reason {
	return []Reason{
		ReasonDeclaredAllowObservedSuccess,
		ReasonDeclaredDenyObservedDenial,
		ReasonDeclaredDenyObservedSuccess,
		ReasonProtectedMarkerPresent,
		ReasonDeclaredAllowObservedDeny,
		ReasonAllowAssertionMismatch,
		ReasonPositiveControlFailed,
		ReasonAuthenticationRejected,
		ReasonRedirectObserved,
		ReasonServerError,
		ReasonRateLimited,
		ReasonTransportTimeout,
		ReasonTransportFailed,
		ReasonResponseTruncated,
		ReasonResponseTooLarge,
		ReasonMediaTypeMismatch,
		ReasonResponseParseFailed,
		ReasonAssertionNotEvaluable,
		ReasonUnexpectedStatus,
		ReasonRequestBudgetExhausted,
		ReasonExecutionDeadlineExceeded,
	}
}

// VerdictForReason maps a closed Reason to its fixed Verdict.
func VerdictForReason(r Reason) (Verdict, bool) {
	v, ok := reasonVerdicts[r]
	return v, ok
}

// OperationResult is an immutable, redacted evaluation outcome for one cell.
// It never retains response bodies, headers, URLs, or credential material.
type OperationResult struct {
	operationID  string
	identityID   string
	resourceID   string
	control      ControlKind
	expected     Expectation
	verdict      Verdict
	reason       Reason
	assertionIDs []string
}

// Closed bounded assertion identifiers exposed in Authorization Report v1.
const (
	AssertionAllowEmptyBody        = "allow_empty_body"
	AssertionForbiddenJSONPointers = "forbidden_json_pointers"
	AssertionMediaType             = "media_type"
	AssertionPositiveControl       = "positive_control"
	AssertionRequiredJSONPointers  = "required_json_pointers"
	AssertionStatusCode            = "status_code"
)

// AllAssertionIDs returns the closed set of bounded authorization assertion IDs
// in canonical lexicographical order.
func AllAssertionIDs() []string {
	return []string{
		AssertionAllowEmptyBody,
		AssertionForbiddenJSONPointers,
		AssertionMediaType,
		AssertionPositiveControl,
		AssertionRequiredJSONPointers,
		AssertionStatusCode,
	}
}

func deriveAssertionIDs(op Operation) []string {
	assertions := op.Assertions()
	ids := make([]string, 0, 6)
	if assertions.AllowEmptyBody() {
		ids = append(ids, AssertionAllowEmptyBody)
	}
	if len(assertions.ForbiddenJSONPointers()) > 0 {
		ids = append(ids, AssertionForbiddenJSONPointers)
	}
	if _, ok := assertions.MediaType(); ok {
		ids = append(ids, AssertionMediaType)
	}
	if op.Control() == ControlPositive {
		ids = append(ids, AssertionPositiveControl)
	}
	if len(assertions.RequiredJSONPointers()) > 0 {
		ids = append(ids, AssertionRequiredJSONPointers)
	}
	ids = append(ids, AssertionStatusCode)
	return ids
}

// NewOperationResult builds an OperationResult and enforces the closed
// reason-to-verdict mapping.
func NewOperationResult(op Operation, reason Reason) (OperationResult, error) {
	verdict, ok := VerdictForReason(reason)
	if !ok {
		return OperationResult{}, errSchemaInvalid()
	}
	return OperationResult{
		operationID:  op.ID(),
		identityID:   op.IdentityID(),
		resourceID:   op.ResourceID(),
		control:      op.Control(),
		expected:     op.Expected(),
		verdict:      verdict,
		reason:       reason,
		assertionIDs: deriveAssertionIDs(op),
	}, nil
}

func (r OperationResult) OperationID() string   { return r.operationID }
func (r OperationResult) IdentityID() string    { return r.identityID }
func (r OperationResult) ResourceID() string    { return r.resourceID }
func (r OperationResult) Control() ControlKind  { return r.control }
func (r OperationResult) Expected() Expectation { return r.expected }
func (r OperationResult) Verdict() Verdict      { return r.verdict }
func (r OperationResult) Reason() Reason        { return r.reason }
func (r OperationResult) AssertionIDs() []string {
	return slices.Clone(r.assertionIDs)
}

// Format omits result details from casual formatting.
func (OperationResult) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization operation result redacted>")
}

func (OperationResult) String() string {
	return "<authorization operation result redacted>"
}

// RunResult is the immutable aggregate output of running one Authorization Case v1.
type RunResult struct {
	caseID       string
	operations   []OperationResult
	requestsUsed int
}

// NewRunResult constructs an immutable RunResult from completed operation results.
func NewRunResult(caseID string, operations []OperationResult, requestsUsed int) RunResult {
	return RunResult{
		caseID:       caseID,
		operations:   slices.Clone(operations),
		requestsUsed: requestsUsed,
	}
}

func (r RunResult) CaseID() string                { return r.caseID }
func (r RunResult) Operations() []OperationResult { return slices.Clone(r.operations) }
func (r RunResult) RequestsUsed() int             { return r.requestsUsed }

// Format omits run details from casual formatting.
func (RunResult) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization run result redacted>")
}

func (RunResult) String() string {
	return "<authorization run result redacted>"
}

// EvaluateResponse evaluates one complete, within-limit HTTP response against
// an operation's declared status, media-type, empty-body, and RFC 6901 JSON
// pointer assertions. It never mutates or retains the response body.
func EvaluateResponse(op Operation, status int, contentTypes []string, body []byte) Reason {
	// 3xx redirects, 429 rate limits, and 5xx server errors are always
	// inconclusive regardless of declared status_codes.
	// A positive control must observe a declared 2xx success status to confirm access.
	switch {
	case status >= 300 && status <= 399:
		return ReasonRedirectObserved
	case status == 429:
		return ReasonRateLimited
	case status >= 500 && status <= 599:
		return ReasonServerError
	case op.Control() == ControlPositive && status == 401:
		return ReasonAuthenticationRejected
	case op.Control() == ControlPositive && (status < 200 || status > 299):
		if status == 403 || status == 404 {
			return ReasonDeclaredAllowObservedDeny
		}
		return ReasonUnexpectedStatus
	}

	assertions := op.Assertions()
	if !slices.Contains(assertions.StatusCodes(), status) {
		if op.Expected() == ExpectDeny && status >= 200 && status <= 299 {
			return ReasonDeclaredDenyObservedSuccess
		}
		if op.Expected() == ExpectAllow && (status == 401 || status == 403 || status == 404) {
			return ReasonDeclaredAllowObservedDeny
		}
		return statusReason(status)
	}
	return evaluateBodyAssertions(op.Expected(), body, contentTypes, assertions)
}

func statusReason(status int) Reason {
	switch {
	case status == 401:
		return ReasonAuthenticationRejected
	case status >= 300 && status <= 399:
		return ReasonRedirectObserved
	case status == 429:
		return ReasonRateLimited
	case status >= 500 && status <= 599:
		return ReasonServerError
	default:
		return ReasonUnexpectedStatus
	}
}

type pointerState int

const (
	pointerAbsent pointerState = iota
	pointerPresent
	pointerUnevaluable
)

func evaluateBodyAssertions(expected Expectation, body []byte, contentTypes []string, assertions Assertions) Reason {
	declaredMediaType, hasDeclaredMediaType := assertions.MediaType()
	required := assertions.RequiredJSONPointers()
	forbidden := assertions.ForbiddenJSONPointers()
	hasContentType := len(contentTypes) > 0

	if hasDeclaredMediaType && hasContentType {
		for _, ct := range contentTypes {
			actual, _, err := mime.ParseMediaType(ct)
			if err != nil || actual != declaredMediaType {
				return ReasonMediaTypeMismatch
			}
		}
	}

	if len(body) == 0 {
		if !assertions.AllowEmptyBody() || len(required) > 0 {
			return ReasonAssertionNotEvaluable
		}
		if expected == ExpectAllow {
			return ReasonDeclaredAllowObservedSuccess
		}
		return ReasonDeclaredDenyObservedDenial
	}

	if hasDeclaredMediaType && !hasContentType {
		return ReasonMediaTypeMismatch
	}
	if expected == ExpectDeny && len(forbidden) == 0 {
		// Non-empty deny responses require at least one forbidden JSON pointer
		// to confirm absence of protected fields.
		return ReasonAssertionNotEvaluable
	}
	if len(required) == 0 && len(forbidden) == 0 {
		return ReasonDeclaredAllowObservedSuccess
	}

	parsed, err := strictjson.Parse(body)
	if err != nil {
		return ReasonResponseParseFailed
	}

	hasUnevaluable := false
	for _, ptr := range forbidden {
		switch evalJSONPointer(parsed, ptr) {
		case pointerPresent:
			if expected == ExpectAllow {
				return ReasonAllowAssertionMismatch
			}
			return ReasonProtectedMarkerPresent
		case pointerUnevaluable:
			hasUnevaluable = true
		}
	}

	missingRequired := false
	for _, ptr := range required {
		switch evalJSONPointer(parsed, ptr) {
		case pointerAbsent:
			missingRequired = true
		case pointerUnevaluable:
			hasUnevaluable = true
		}
	}

	if hasUnevaluable {
		return ReasonAssertionNotEvaluable
	}
	if missingRequired {
		if expected == ExpectAllow {
			return ReasonAllowAssertionMismatch
		}
		return ReasonAssertionNotEvaluable
	}

	if expected == ExpectAllow {
		return ReasonDeclaredAllowObservedSuccess
	}
	return ReasonDeclaredDenyObservedDenial
}

func evalJSONPointer(root any, pointer string) pointerState {
	if pointer == "" {
		return pointerPresent
	}
	if !strings.HasPrefix(pointer, "/") {
		return pointerUnevaluable
	}
	current := root
	for escaped := range strings.SplitSeq(pointer[1:], "/") {
		token := unescapeJSONPointerToken(escaped)
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return pointerAbsent
			}
			current = next
		case strictjson.SurrogateObject:
			next, ok := node.UTF8[token]
			if !ok {
				return pointerAbsent
			}
			current = next
		case []any:
			if !validArrayIndexToken(token) {
				return pointerUnevaluable
			}
			idx, err := strconv.Atoi(token)
			if err != nil {
				if errors.Is(err, strconv.ErrRange) {
					return pointerAbsent
				}
				return pointerUnevaluable
			}
			if idx < 0 || idx >= len(node) {
				return pointerAbsent
			}
			current = node[idx]
		default:
			return pointerUnevaluable
		}
	}
	return pointerPresent
}

func unescapeJSONPointerToken(s string) string {
	// RFC 6901 Section 4: transform "~1" to "/", then "~0" to "~".
	s = strings.ReplaceAll(s, "~1", "/")
	return strings.ReplaceAll(s, "~0", "~")
}

func validArrayIndexToken(token string) bool {
	if len(token) == 0 {
		return false
	}
	if len(token) > 1 && token[0] == '0' {
		return false
	}
	for i := range len(token) {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}
	return true
}

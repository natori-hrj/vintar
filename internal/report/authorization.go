package report

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/strictjson"
)

const (
	AuthorizationReportVersion = 1
	AuthorizationReportType    = "authorization_regression"
	maxAuthzIdentities         = 32
	maxAuthzOperations         = 128
	maxAuthzAssertionIDs       = 6
	maxAuthzReportBytes        = 1 << 20
)

var (
	errAuthzReportInput   = errors.New("invalid authorization report input")
	errAuthzReportInvalid = errors.New("invalid authorization report")
	authzAliasPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// AuthorizationCaseCounts summarizes per-case operation verdicts.
type AuthorizationCaseCounts struct {
	Conforms     int `json:"conforms"`
	Inconclusive int `json:"inconclusive"`
	Violation    int `json:"violation"`
}

// AuthorizationOperationResult is one projected authorization cell in
// Authorization Report v1. It contains only aliases, verdicts, closed reasons,
// and bounded assertion IDs—never bodies, headers, URLs, digests, or secrets.
type AuthorizationOperationResult struct {
	AssertionIDs []string                  `json:"assertion_ids"`
	Control      authorization.ControlKind `json:"control"`
	Expected     authorization.Expectation `json:"expected"`
	IdentityID   string                    `json:"identity_id"`
	OperationID  string                    `json:"operation_id"`
	ReasonCode   authorization.Reason      `json:"reason_code"`
	ResourceID   string                    `json:"resource_id"`
	Verdict      authorization.Verdict     `json:"verdict"`
}

// AuthorizationCaseResult is one executed authorization case in
// Authorization Report v1.
type AuthorizationCaseResult struct {
	CaseID       string                         `json:"case_id"`
	Counts       AuthorizationCaseCounts        `json:"counts"`
	Operations   []AuthorizationOperationResult `json:"operations"`
	RequestsUsed int64                          `json:"requests_used"`
	Status       Status                         `json:"status"`
}

// AuthorizationReport is the closed v1 envelope for authorization regression
// runs, separate from SQLi regression_batch v1.
type AuthorizationReport struct {
	Cases         []AuthorizationCaseResult `json:"cases"`
	Complete      bool                      `json:"complete"`
	Counts        Counts                    `json:"counts"`
	ExecutedIDs   []string                  `json:"executed_case_ids"`
	ExecutedCount int                       `json:"executed_count"`
	ExitCode      int                       `json:"exit_code"`
	NotRunIDs     []string                  `json:"not_run_case_ids"`
	PlannedIDs    []string                  `json:"planned_case_ids"`
	PlannedCount  int                       `json:"planned_count"`
	ReportType    string                    `json:"report_type"`
	RequestsUsed  int64                     `json:"requests_used"`
	SchemaVersion int                       `json:"schema_version"`
	Status        Status                    `json:"status"`
}

// ProjectAuthorizationReport projects executed runner results into a validated
// Authorization Report v1 envelope and computes its CI exit code.
// Executed results must correspond to a non-empty prefix of plannedCaseIDs.
func ProjectAuthorizationReport(plannedCaseIDs []string, executed []authorization.RunResult) (AuthorizationReport, int, error) {
	if len(executed) == 0 || len(executed) > len(plannedCaseIDs) || !validAuthzCaseIDs(plannedCaseIDs) {
		return AuthorizationReport{}, 2, errAuthzReportInput
	}

	cases := make([]AuthorizationCaseResult, 0, len(executed))
	totals := batchTotals{counts: Counts{NotRun: len(plannedCaseIDs) - len(executed)}}

	for i, runRes := range executed {
		if runRes.CaseID() != plannedCaseIDs[i] {
			return AuthorizationReport{}, 2, errAuthzReportInput
		}
		caseRes, err := projectAuthorizationCase(runRes)
		if err != nil {
			return AuthorizationReport{}, 2, errAuthzReportInput
		}
		if err := totals.add(caseRes.Status, caseRes.RequestsUsed); err != nil {
			return AuthorizationReport{}, 2, errAuthzReportInput
		}
		cases = append(cases, caseRes)
	}

	status, exit := totals.counts.result()
	planned := slices.Clone(plannedCaseIDs)
	executedIDs := slices.Clone(plannedCaseIDs[:len(executed)])
	notRunIDs := make([]string, len(plannedCaseIDs)-len(executed))
	copy(notRunIDs, plannedCaseIDs[len(executed):])

	rep := AuthorizationReport{
		SchemaVersion: AuthorizationReportVersion,
		ReportType:    AuthorizationReportType,
		Status:        status,
		Complete:      len(notRunIDs) == 0,
		ExitCode:      exit,
		PlannedIDs:    planned,
		ExecutedIDs:   executedIDs,
		NotRunIDs:     notRunIDs,
		PlannedCount:  len(planned),
		ExecutedCount: len(executedIDs),
		RequestsUsed:  totals.requests,
		Counts:        totals.counts,
		Cases:         cases,
	}
	if err := rep.Validate(); err != nil {
		return AuthorizationReport{}, 2, errAuthzReportInput
	}
	return rep, exit, nil
}

// MarshalAuthorizationReport projects and serializes an Authorization Report v1
// JSON document followed by a trailing newline. Invalid input produces no
// report, exit code 2, and a fixed error that never echoes input.
func MarshalAuthorizationReport(plannedCaseIDs []string, executed []authorization.RunResult, pretty bool) ([]byte, int, error) {
	rep, exit, err := ProjectAuthorizationReport(plannedCaseIDs, executed)
	if err != nil {
		return nil, 2, errAuthzReportInput
	}
	var data []byte
	if pretty {
		data, err = json.MarshalIndent(rep, "", "  ")
	} else {
		data, err = json.Marshal(rep)
	}
	if err != nil {
		return nil, 2, errAuthzReportInput
	}
	wire := append(data, '\n')
	if len(wire) > maxAuthzReportBytes {
		return nil, 2, errAuthzReportInput
	}
	return wire, exit, nil
}

func projectAuthorizationCase(runRes authorization.RunResult) (AuthorizationCaseResult, error) {
	ops := runRes.Operations()
	if len(ops) == 0 || len(ops) > maxAuthzOperations || runRes.RequestsUsed() < 0 {
		return AuthorizationCaseResult{}, errAuthzReportInput
	}
	reqUsed := int64(runRes.RequestsUsed())
	if reqUsed > maxJSONCount {
		return AuthorizationCaseResult{}, errAuthzReportInput
	}

	projected := make([]AuthorizationOperationResult, 0, len(ops))
	var counts AuthorizationCaseCounts
	for _, op := range ops {
		verdict, ok := authorization.VerdictForReason(op.Reason())
		if !ok || verdict != op.Verdict() {
			return AuthorizationCaseResult{}, errAuthzReportInput
		}
		switch verdict {
		case authorization.VerdictConforms:
			counts.Conforms++
		case authorization.VerdictViolation:
			counts.Violation++
		case authorization.VerdictInconclusive:
			counts.Inconclusive++
		default:
			return AuthorizationCaseResult{}, errAuthzReportInput
		}
		projected = append(projected, AuthorizationOperationResult{
			OperationID:  op.OperationID(),
			IdentityID:   op.IdentityID(),
			ResourceID:   op.ResourceID(),
			Control:      op.Control(),
			Expected:     op.Expected(),
			Verdict:      op.Verdict(),
			ReasonCode:   op.Reason(),
			AssertionIDs: op.AssertionIDs(),
		})
	}

	return AuthorizationCaseResult{
		CaseID:       runRes.CaseID(),
		Status:       counts.status(),
		RequestsUsed: reqUsed,
		Counts:       counts,
		Operations:   projected,
	}, nil
}

func (c AuthorizationCaseCounts) status() Status {
	if c.Violation != 0 {
		return Fail
	}
	if c.Inconclusive != 0 {
		return Inconclusive
	}
	return Pass
}

// ValidateSummary verifies all Authorization Report v1 invariants and checks
// that the process exit code matches the report's exit_code.
func (r AuthorizationReport) ValidateSummary(processExit int) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if processExit != r.ExitCode {
		return errAuthzReportInvalid
	}
	return nil
}

// Validate verifies structural bounds and cross-field semantic accounting for
// an Authorization Report v1 document.
func (r AuthorizationReport) Validate() error {
	if r.SchemaVersion != AuthorizationReportVersion || r.ReportType != AuthorizationReportType {
		return errAuthzReportInvalid
	}
	if !r.validCaseOrder() {
		return errAuthzReportInvalid
	}
	if r.PlannedCount != len(r.PlannedIDs) || r.ExecutedCount != len(r.ExecutedIDs) ||
		r.Complete != (len(r.NotRunIDs) == 0) {
		return errAuthzReportInvalid
	}

	totals := batchTotals{counts: Counts{NotRun: len(r.NotRunIDs)}}
	batchStopped := false
	for i, c := range r.Cases {
		if batchStopped {
			return errAuthzReportInvalid
		}
		if c.CaseID != r.ExecutedIDs[i] {
			return errAuthzReportInvalid
		}
		if err := validateAuthorizationCase(c); err != nil {
			return err
		}
		if err := totals.add(c.Status, c.RequestsUsed); err != nil {
			return errAuthzReportInvalid
		}
		lastReason := c.Operations[len(c.Operations)-1].ReasonCode
		if lastReason == authorization.ReasonExecutionDeadlineExceeded ||
			lastReason == authorization.ReasonRequestBudgetExhausted {
			batchStopped = true
		}
	}

	if r.Counts != totals.counts || r.RequestsUsed != totals.requests {
		return errAuthzReportInvalid
	}
	status, exit := totals.counts.result()
	if r.Status != status || r.ExitCode != exit {
		return errAuthzReportInvalid
	}
	return nil
}

func (r AuthorizationReport) validCaseOrder() bool {
	if r.PlannedIDs == nil || r.ExecutedIDs == nil || r.NotRunIDs == nil || r.Cases == nil {
		return false
	}
	if len(r.ExecutedIDs) == 0 || !validAuthzCaseIDs(r.PlannedIDs) ||
		len(r.PlannedIDs) != len(r.ExecutedIDs)+len(r.NotRunIDs) ||
		len(r.Cases) != len(r.ExecutedIDs) {
		return false
	}
	if !slices.Equal(r.PlannedIDs[:len(r.ExecutedIDs)], r.ExecutedIDs) ||
		!slices.Equal(r.PlannedIDs[len(r.ExecutedIDs):], r.NotRunIDs) {
		return false
	}
	return true
}

func validAuthzCaseIDs(ids []string) bool {
	if len(ids) == 0 || len(ids) > maxCaseCount {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] || !authzAliasPattern.MatchString(id) {
			return false
		}
		seen[id] = true
	}
	return true
}

func validateAuthorizationCase(c AuthorizationCaseResult) error {
	if !authzAliasPattern.MatchString(c.CaseID) {
		return errAuthzReportInvalid
	}
	if c.Operations == nil || len(c.Operations) == 0 || len(c.Operations) > maxAuthzOperations {
		return errAuthzReportInvalid
	}
	if c.RequestsUsed < 0 || c.RequestsUsed > maxJSONCount || c.RequestsUsed > int64(len(c.Operations)) {
		return errAuthzReportInvalid
	}

	seenOps := make(map[string]bool, len(c.Operations))
	identities := make(map[string]bool)
	hasPositiveControl := make(map[string]bool)
	seenNonPositive := make(map[string]bool)
	var stopReason authorization.Reason
	hasDeadlineStop := false
	var minRequests, maxRequests int64
	var counts AuthorizationCaseCounts

	for _, op := range c.Operations {
		if seenOps[op.OperationID] || !authzAliasPattern.MatchString(op.OperationID) ||
			!authzAliasPattern.MatchString(op.IdentityID) || !authzAliasPattern.MatchString(op.ResourceID) {
			return errAuthzReportInvalid
		}
		seenOps[op.OperationID] = true
		identities[op.IdentityID] = true

		if stopReason != "" {
			if op.ReasonCode != stopReason {
				return errAuthzReportInvalid
			}
		} else if op.ReasonCode == authorization.ReasonExecutionDeadlineExceeded ||
			op.ReasonCode == authorization.ReasonRequestBudgetExhausted {
			stopReason = op.ReasonCode
		}

		switch op.Control {
		case authorization.ControlPositive:
			if seenNonPositive[op.IdentityID] {
				return errAuthzReportInvalid
			}
			if op.Expected != authorization.ExpectAllow {
				return errAuthzReportInvalid
			}
			if !validPositiveControlReason(op.ReasonCode) {
				return errAuthzReportInvalid
			}
			hasPositiveControl[op.IdentityID] = true
		case authorization.ControlNegative:
			if op.Expected != authorization.ExpectAllow && op.Expected != authorization.ExpectDeny {
				return errAuthzReportInvalid
			}
			seenNonPositive[op.IdentityID] = true
		default:
			return errAuthzReportInvalid
		}

		expectedVerdict, ok := authorization.VerdictForReason(op.ReasonCode)
		if !ok || op.Verdict != expectedVerdict {
			return errAuthzReportInvalid
		}
		if !validReasonForExpectation(op.Expected, op.ReasonCode) {
			return errAuthzReportInvalid
		}
		if !validAuthzAssertionIDs(op.Control, op.Expected, op.ReasonCode, op.AssertionIDs) {
			return errAuthzReportInvalid
		}

		if op.ReasonCode == authorization.ReasonExecutionDeadlineExceeded {
			if !hasDeadlineStop {
				hasDeadlineStop = true
				maxRequests++
			}
		} else {
			opMin, opMax := operationRequestBounds(op.Expected, op.ReasonCode)
			minRequests += opMin
			maxRequests += opMax
		}

		switch op.Verdict {
		case authorization.VerdictConforms:
			counts.Conforms++
		case authorization.VerdictViolation:
			counts.Violation++
		case authorization.VerdictInconclusive:
			counts.Inconclusive++
		default:
			return errAuthzReportInvalid
		}
	}

	if len(identities) > maxAuthzIdentities {
		return errAuthzReportInvalid
	}
	for id := range identities {
		if !hasPositiveControl[id] {
			return errAuthzReportInvalid
		}
	}
	seenFailedControl := make(map[string]bool)
	var seenStop authorization.Reason
	for _, op := range c.Operations {
		if op.Control != authorization.ControlPositive &&
			op.ReasonCode == authorization.ReasonPositiveControlFailed &&
			!seenFailedControl[op.IdentityID] {
			return errAuthzReportInvalid
		}
		if op.Expected == authorization.ExpectDeny && seenFailedControl[op.IdentityID] {
			if seenStop != "" {
				if op.ReasonCode != seenStop {
					return errAuthzReportInvalid
				}
			} else if op.ReasonCode != authorization.ReasonPositiveControlFailed {
				return errAuthzReportInvalid
			}
		}
		if op.Expected == authorization.ExpectAllow && op.Control != authorization.ControlPositive &&
			seenFailedControl[op.IdentityID] && !validPositiveControlReason(op.ReasonCode) {
			return errAuthzReportInvalid
		}
		if op.Control == authorization.ControlPositive && op.ReasonCode == authorization.ReasonPositiveControlFailed {
			seenFailedControl[op.IdentityID] = true
		}
		if seenStop == "" &&
			(op.ReasonCode == authorization.ReasonExecutionDeadlineExceeded ||
				op.ReasonCode == authorization.ReasonRequestBudgetExhausted) {
			seenStop = op.ReasonCode
		}
	}
	if c.RequestsUsed < minRequests || c.RequestsUsed > maxRequests {
		return errAuthzReportInvalid
	}

	if c.Counts != counts || c.Status != counts.status() {
		return errAuthzReportInvalid
	}
	return nil
}

func validPositiveControlReason(reason authorization.Reason) bool {
	switch reason {
	case authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonPositiveControlFailed,
		authorization.ReasonRequestBudgetExhausted,
		authorization.ReasonExecutionDeadlineExceeded:
		return true
	default:
		return false
	}
}

func operationRequestBounds(expected authorization.Expectation, reason authorization.Reason) (minReq, maxReq int64) {
	switch reason {
	case authorization.ReasonRequestBudgetExhausted:
		return 0, 0
	case authorization.ReasonPositiveControlFailed:
		// Deny cells are skipped before dispatch when their identity's positive
		// control fails; positive controls and allow cells still send a request.
		if expected == authorization.ExpectDeny {
			return 0, 0
		}
		return 1, 1
	default:
		return 1, 1
	}
}

func validReasonForExpectation(expected authorization.Expectation, reason authorization.Reason) bool {
	switch reason {
	case authorization.ReasonDeclaredAllowObservedSuccess,
		authorization.ReasonDeclaredAllowObservedDeny,
		authorization.ReasonAllowAssertionMismatch:
		return expected == authorization.ExpectAllow
	case authorization.ReasonDeclaredDenyObservedDenial,
		authorization.ReasonDeclaredDenyObservedSuccess,
		authorization.ReasonProtectedMarkerPresent,
		authorization.ReasonAuthenticationRejected:
		return expected == authorization.ExpectDeny
	default:
		return true
	}
}

var closedAssertionIDs = map[string]bool{
	authorization.AssertionAllowEmptyBody:        true,
	authorization.AssertionForbiddenJSONPointers: true,
	authorization.AssertionMediaType:             true,
	authorization.AssertionPositiveControl:       true,
	authorization.AssertionRequiredJSONPointers:  true,
	authorization.AssertionStatusCode:            true,
}

func validAuthzAssertionIDs(control authorization.ControlKind, expected authorization.Expectation, reason authorization.Reason, ids []string) bool {
	if len(ids) == 0 || len(ids) > maxAuthzAssertionIDs {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !closedAssertionIDs[id] || seen[id] {
			return false
		}
		seen[id] = true
	}
	if !seen[authorization.AssertionStatusCode] {
		return false
	}
	hasPositive := seen[authorization.AssertionPositiveControl]
	if control == authorization.ControlPositive && !hasPositive {
		return false
	}
	if control != authorization.ControlPositive && hasPositive {
		return false
	}
	if expected == authorization.ExpectDeny &&
		!seen[authorization.AssertionForbiddenJSONPointers] &&
		!seen[authorization.AssertionAllowEmptyBody] {
		return false
	}
	if (seen[authorization.AssertionRequiredJSONPointers] || seen[authorization.AssertionForbiddenJSONPointers]) &&
		!seen[authorization.AssertionMediaType] {
		return false
	}
	switch reason {
	case authorization.ReasonDeclaredDenyObservedDenial:
		if !seen[authorization.AssertionForbiddenJSONPointers] &&
			!(seen[authorization.AssertionAllowEmptyBody] && !seen[authorization.AssertionRequiredJSONPointers]) {
			return false
		}
	case authorization.ReasonProtectedMarkerPresent:
		if !seen[authorization.AssertionForbiddenJSONPointers] {
			return false
		}
	case authorization.ReasonMediaTypeMismatch:
		if !seen[authorization.AssertionMediaType] {
			return false
		}
	case authorization.ReasonResponseParseFailed:
		if expected == authorization.ExpectDeny {
			if !seen[authorization.AssertionForbiddenJSONPointers] {
				return false
			}
		} else if !seen[authorization.AssertionRequiredJSONPointers] && !seen[authorization.AssertionForbiddenJSONPointers] {
			return false
		}
	case authorization.ReasonAllowAssertionMismatch:
		if !seen[authorization.AssertionRequiredJSONPointers] && !seen[authorization.AssertionForbiddenJSONPointers] {
			return false
		}
	case authorization.ReasonAssertionNotEvaluable:
		if expected == authorization.ExpectAllow &&
			seen[authorization.AssertionAllowEmptyBody] &&
			!seen[authorization.AssertionRequiredJSONPointers] &&
			!seen[authorization.AssertionForbiddenJSONPointers] {
			return false
		}
	}
	return true
}

// ParseAuthorizationReport strictly parses and validates a JSON-encoded
// Authorization Report v1 document. It rejects duplicate keys, lone surrogates,
// non-integer numbers in integer fields, any unknown or omitted-material fields
// (such as bodies, headers, URLs, digests, credentials, or SQLi fields), and
// any cross-field accounting inconsistencies.
func ParseAuthorizationReport(data []byte) (AuthorizationReport, error) {
	raw, err := strictjson.Parse(data)
	if err != nil {
		return AuthorizationReport{}, errAuthzReportInvalid
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return AuthorizationReport{}, errAuthzReportInvalid
	}
	if err := requireExactKeys(obj, authzReportRootKeys); err != nil {
		return AuthorizationReport{}, err
	}

	schemaVersion, err := strictInt(obj["schema_version"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	reportType, err := strictString(obj["report_type"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	statusStr, err := strictString(obj["status"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	complete, err := strictBool(obj["complete"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	exitCode, err := strictInt(obj["exit_code"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	plannedIDs, err := strictStringSlice(obj["planned_case_ids"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	executedIDs, err := strictStringSlice(obj["executed_case_ids"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	notRunIDs, err := strictStringSlice(obj["not_run_case_ids"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	plannedCount, err := strictInt(obj["planned_count"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	executedCount, err := strictInt(obj["executed_count"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	requestsUsed, err := strictInt64(obj["requests_used"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	counts, err := parseRunCounts(obj["counts"])
	if err != nil {
		return AuthorizationReport{}, err
	}
	cases, err := parseAuthzCases(obj["cases"])
	if err != nil {
		return AuthorizationReport{}, err
	}

	rep := AuthorizationReport{
		SchemaVersion: schemaVersion,
		ReportType:    reportType,
		Status:        Status(statusStr),
		Complete:      complete,
		ExitCode:      exitCode,
		PlannedIDs:    plannedIDs,
		ExecutedIDs:   executedIDs,
		NotRunIDs:     notRunIDs,
		PlannedCount:  plannedCount,
		ExecutedCount: executedCount,
		RequestsUsed:  requestsUsed,
		Counts:        counts,
		Cases:         cases,
	}
	if err := rep.Validate(); err != nil {
		return AuthorizationReport{}, err
	}
	return rep, nil
}

var (
	authzReportRootKeys = []string{
		"cases",
		"complete",
		"counts",
		"executed_case_ids",
		"executed_count",
		"exit_code",
		"not_run_case_ids",
		"planned_case_ids",
		"planned_count",
		"report_type",
		"requests_used",
		"schema_version",
		"status",
	}
	authzRunCountsKeys  = []string{"fail", "inconclusive", "not_run", "pass"}
	authzCaseKeys       = []string{"case_id", "counts", "operations", "requests_used", "status"}
	authzCaseCountsKeys = []string{"conforms", "inconclusive", "violation"}
	authzOperationKeys  = []string{
		"assertion_ids",
		"control",
		"expected",
		"identity_id",
		"operation_id",
		"reason_code",
		"resource_id",
		"verdict",
	}
)

func requireExactKeys(obj map[string]any, expected []string) error {
	if len(obj) != len(expected) {
		return errAuthzReportInvalid
	}
	for _, k := range expected {
		if _, ok := obj[k]; !ok {
			return errAuthzReportInvalid
		}
	}
	return nil
}

func parseRunCounts(v any) (Counts, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return Counts{}, errAuthzReportInvalid
	}
	if err := requireExactKeys(obj, authzRunCountsKeys); err != nil {
		return Counts{}, err
	}
	pass, err := strictInt(obj["pass"])
	if err != nil {
		return Counts{}, err
	}
	fail, err := strictInt(obj["fail"])
	if err != nil {
		return Counts{}, err
	}
	inc, err := strictInt(obj["inconclusive"])
	if err != nil {
		return Counts{}, err
	}
	notRun, err := strictInt(obj["not_run"])
	if err != nil {
		return Counts{}, err
	}
	return Counts{Pass: pass, Fail: fail, Inconclusive: inc, NotRun: notRun}, nil
}

func parseAuthzCases(v any) ([]AuthorizationCaseResult, error) {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 || len(arr) > maxCaseCount {
		return nil, errAuthzReportInvalid
	}
	out := make([]AuthorizationCaseResult, 0, len(arr))
	for _, elem := range arr {
		obj, ok := elem.(map[string]any)
		if !ok {
			return nil, errAuthzReportInvalid
		}
		if err := requireExactKeys(obj, authzCaseKeys); err != nil {
			return nil, err
		}
		caseID, err := strictString(obj["case_id"])
		if err != nil {
			return nil, err
		}
		statusStr, err := strictString(obj["status"])
		if err != nil {
			return nil, err
		}
		reqUsed, err := strictInt64(obj["requests_used"])
		if err != nil {
			return nil, err
		}
		counts, err := parseCaseCounts(obj["counts"])
		if err != nil {
			return nil, err
		}
		ops, err := parseAuthzOperations(obj["operations"])
		if err != nil {
			return nil, err
		}
		out = append(out, AuthorizationCaseResult{
			CaseID:       caseID,
			Status:       Status(statusStr),
			RequestsUsed: reqUsed,
			Counts:       counts,
			Operations:   ops,
		})
	}
	return out, nil
}

func parseCaseCounts(v any) (AuthorizationCaseCounts, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return AuthorizationCaseCounts{}, errAuthzReportInvalid
	}
	if err := requireExactKeys(obj, authzCaseCountsKeys); err != nil {
		return AuthorizationCaseCounts{}, err
	}
	conforms, err := strictInt(obj["conforms"])
	if err != nil {
		return AuthorizationCaseCounts{}, err
	}
	violation, err := strictInt(obj["violation"])
	if err != nil {
		return AuthorizationCaseCounts{}, err
	}
	inc, err := strictInt(obj["inconclusive"])
	if err != nil {
		return AuthorizationCaseCounts{}, err
	}
	return AuthorizationCaseCounts{
		Conforms:     conforms,
		Violation:    violation,
		Inconclusive: inc,
	}, nil
}

func parseAuthzOperations(v any) ([]AuthorizationOperationResult, error) {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 || len(arr) > maxAuthzOperations {
		return nil, errAuthzReportInvalid
	}
	out := make([]AuthorizationOperationResult, 0, len(arr))
	for _, elem := range arr {
		obj, ok := elem.(map[string]any)
		if !ok {
			return nil, errAuthzReportInvalid
		}
		if err := requireExactKeys(obj, authzOperationKeys); err != nil {
			return nil, err
		}
		opID, err := strictString(obj["operation_id"])
		if err != nil {
			return nil, err
		}
		identID, err := strictString(obj["identity_id"])
		if err != nil {
			return nil, err
		}
		resID, err := strictString(obj["resource_id"])
		if err != nil {
			return nil, err
		}
		ctrl, err := strictString(obj["control"])
		if err != nil {
			return nil, err
		}
		exp, err := strictString(obj["expected"])
		if err != nil {
			return nil, err
		}
		verdict, err := strictString(obj["verdict"])
		if err != nil {
			return nil, err
		}
		reason, err := strictString(obj["reason_code"])
		if err != nil {
			return nil, err
		}
		assertionIDs, err := strictStringSlice(obj["assertion_ids"])
		if err != nil {
			return nil, err
		}
		out = append(out, AuthorizationOperationResult{
			OperationID:  opID,
			IdentityID:   identID,
			ResourceID:   resID,
			Control:      authorization.ControlKind(ctrl),
			Expected:     authorization.Expectation(exp),
			Verdict:      authorization.Verdict(verdict),
			ReasonCode:   authorization.Reason(reason),
			AssertionIDs: assertionIDs,
		})
	}
	return out, nil
}

func strictString(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errAuthzReportInvalid
	}
	return s, nil
}

func strictBool(v any) (bool, error) {
	b, ok := v.(bool)
	if !ok {
		return false, errAuthzReportInvalid
	}
	return b, nil
}

func strictInt(v any) (int, error) {
	n, err := strictInt64(v)
	if err != nil || n < 0 || n > maxCaseCount {
		return 0, errAuthzReportInvalid
	}
	return int(n), nil
}

func strictInt64(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, errAuthzReportInvalid
	}
	n, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil || n < 0 || n > maxJSONCount {
		return 0, errAuthzReportInvalid
	}
	return n, nil
}

func strictStringSlice(v any) ([]string, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errAuthzReportInvalid
	}
	out := make([]string, 0, len(arr))
	for _, elem := range arr {
		s, err := strictString(elem)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

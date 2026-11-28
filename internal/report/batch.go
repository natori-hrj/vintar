// Package report describes Vintar's versioned public batch report.
package report

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"

	"github.com/natori-hrj/vintar/internal/decision"
)

const (
	BatchVersion = 1
	BatchType    = "regression_batch"
	maxCaseCount = 128
	maxJSONCount = 1<<53 - 1
)

// Status is the CI result, distinct from a check's verdict.
type Status string

const (
	Pass         Status = "pass"
	Fail         Status = "fail"
	Inconclusive Status = "inconclusive"
)

type Counts struct {
	Fail         int `json:"fail"`
	Inconclusive int `json:"inconclusive"`
	NotRun       int `json:"not_run"`
	Pass         int `json:"pass"`
}

// Outcome retains check-specific sections as JSON. Callers validating untrusted
// reports must check those sections against the published schema.
type Outcome struct {
	CaseID           string          `json:"case_id"`
	ExpectedVerdict  string          `json:"expected_verdict"`
	ActualVerdict    string          `json:"actual_verdict"`
	ExpectationMatch bool            `json:"expectation_match"`
	Status           Status          `json:"status"`
	CheckType        string          `json:"check_type,omitempty"`
	ActualReasonCode string          `json:"actual_reason_code,omitempty"`
	RequestCount     *int64          `json:"request_count,omitempty"`
	Verification     json.RawMessage `json:"verification,omitempty"`
	Confirmation     json.RawMessage `json:"confirmation,omitempty"`
	Timing           json.RawMessage `json:"timing,omitempty"`
	Error            json.RawMessage `json:"error,omitempty"`
	DecisionFacts    json.RawMessage `json:"decision_facts,omitempty"`
}

// Batch is the v1 envelope for a saved report whose structure has been
// validated against the schema separately.
type Batch batchEnvelope[Outcome]

// The writer and saved-report reader have the same outer schema. Only the
// representation of check-specific sections differs at the two boundaries.
// Declare fields in wire key order to preserve the v1 writer's encoding.
type batchEnvelope[O any] struct {
	Complete      bool     `json:"complete"`
	Counts        Counts   `json:"counts"`
	ExecutedIDs   []string `json:"executed_case_ids"`
	ExecutedCount int      `json:"executed_count"`
	ExitCode      int      `json:"exit_code"`
	NotRunIDs     []string `json:"not_run_case_ids"`
	Outcomes      []O      `json:"outcomes"`
	PlannedIDs    []string `json:"planned_case_ids"`
	PlannedCount  int      `json:"planned_count"`
	ReportType    string   `json:"report_type"`
	RequestsUsed  int64    `json:"requests_used"`
	SchemaVersion int      `json:"schema_version"`
	Status        Status   `json:"status"`
}

// ValidateSummary checks cross-field accounting after structural schema
// validation. It does not validate the check-specific recorded evidence.
func (b Batch) ValidateSummary(processExit int) error {
	if b.SchemaVersion != BatchVersion || b.ReportType != BatchType {
		return errors.New("unsupported batch report")
	}
	if !b.validCaseOrder() {
		return errors.New("inconsistent batch case ordering")
	}
	if b.PlannedCount != len(b.PlannedIDs) || b.ExecutedCount != len(b.ExecutedIDs) ||
		b.Complete != (len(b.NotRunIDs) == 0) {
		return errors.New("inconsistent batch completion")
	}

	totals := batchTotals{counts: Counts{NotRun: len(b.NotRunIDs)}}
	for i, outcome := range b.Outcomes {
		if outcome.CaseID != b.ExecutedIDs[i] {
			return errors.New("inconsistent batch outcome ordering")
		}
		status, match := classifyOutcome(decision.Verdict(outcome.ExpectedVerdict), decision.Verdict(outcome.ActualVerdict))
		if outcome.ExpectationMatch != match {
			return errors.New("inconsistent expectation match")
		}
		if status != outcome.Status {
			return errors.New("inconsistent batch outcome status")
		}
		requests, err := outcome.requests()
		if err != nil {
			return errors.New("invalid batch outcome request count")
		}
		if err := totals.add(status, requests); err != nil {
			return err
		}
	}

	if b.Counts != totals.counts || b.RequestsUsed != totals.requests {
		return errors.New("inconsistent batch accounting")
	}
	status, exit := totals.counts.result()
	if b.Status != status || b.ExitCode != exit || processExit != exit {
		return errors.New("inconsistent batch status or exit code")
	}
	return nil
}

// Map verdicts without re-evaluating check-specific evidence. A vulnerable
// result fails even when it was expected.
func classifyOutcome(expected, actual decision.Verdict) (Status, bool) {
	match := expected == actual
	if !validVerdict(expected) || !validVerdict(actual) {
		return "", match
	}
	switch {
	case actual == decision.Inconclusive:
		return Inconclusive, match
	case actual == decision.NotDetected && match:
		return Pass, match
	default:
		return Fail, match
	}
}

var caseID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func (b Batch) validCaseOrder() bool {
	if len(b.ExecutedIDs) == 0 || !validPlannedIDs(b.PlannedIDs) ||
		len(b.PlannedIDs) != len(b.ExecutedIDs)+len(b.NotRunIDs) ||
		len(b.Outcomes) != len(b.ExecutedIDs) {
		return false
	}
	if !slices.Equal(b.PlannedIDs[:len(b.ExecutedIDs)], b.ExecutedIDs) ||
		!slices.Equal(b.PlannedIDs[len(b.ExecutedIDs):], b.NotRunIDs) {
		return false
	}
	return true
}

func validPlannedIDs(ids []string) bool {
	if len(ids) > maxCaseCount {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] || !caseID.MatchString(id) {
			return false
		}
		seen[id] = true
	}
	return true
}

type batchTotals struct {
	counts   Counts
	requests int64
}

func (t *batchTotals) add(status Status, requests int64) error {
	if requests < 0 || requests > maxJSONCount-t.requests {
		return errors.New("invalid batch outcome request count")
	}
	switch status {
	case Pass:
		t.counts.Pass++
	case Fail:
		t.counts.Fail++
	case Inconclusive:
		t.counts.Inconclusive++
	default:
		return errors.New("invalid batch outcome status")
	}
	t.requests += requests
	return nil
}

func (o Outcome) requests() (int64, error) {
	if o.RequestCount != nil {
		return *o.RequestCount, nil
	}
	// The original v1 envelope stored this only in verification.
	var legacy struct {
		RequestCount int64 `json:"request_count"`
	}
	if len(o.Verification) != 0 {
		if err := json.Unmarshal(o.Verification, &legacy); err != nil {
			return 0, err
		}
	}
	return legacy.RequestCount, nil
}

func (c Counts) result() (Status, int) {
	if c.Fail != 0 {
		return Fail, 1
	}
	if c.Inconclusive != 0 || c.NotRun != 0 {
		return Inconclusive, 3
	}
	return Pass, 0
}

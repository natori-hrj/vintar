package report

import (
	"encoding/json"
	"errors"

	"github.com/natori-hrj/vintar/internal/decision"
)

// Record is one executed case and its typed, offline decision.
type Record struct {
	CaseID   string
	Expected decision.Verdict
	Decision decision.Result
}

var errBatchInput = errors.New("invalid batch report input")

// MarshalBatch produces one released-shape v1 report followed by a newline.
// Executed records must be a nonempty prefix of planned. An invalid input
// produces no report, exit code 2 and a fixed error that never echoes input.
func MarshalBatch(planned []string, executed []Record, pretty bool) ([]byte, int, error) {
	if len(executed) == 0 || len(executed) > len(planned) || !validPlannedIDs(planned) {
		return nil, 2, errBatchInput
	}
	outcomes := make([]publicOutcome, 0, len(executed))
	totals := batchTotals{counts: Counts{NotRun: len(planned) - len(executed)}}
	for i, record := range executed {
		r := record.Decision
		status, match := classifyOutcome(record.Expected, r.Verdict)
		if record.CaseID != planned[i] || decision.ValidateResult(r) != nil ||
			!validPublicProjection(r) || totals.add(status, r.RequestCount) != nil {
			return nil, 2, errBatchInput
		}
		outcomes = append(outcomes, projectOutcome(record, match, status))
	}
	status, exit := totals.counts.result()
	doc := batchEnvelope[publicOutcome]{
		SchemaVersion: BatchVersion, ReportType: BatchType,
		Status: status, Complete: totals.counts.NotRun == 0, ExitCode: exit,
		PlannedIDs: planned, ExecutedIDs: planned[:len(executed)], NotRunIDs: planned[len(executed):],
		PlannedCount: len(planned), ExecutedCount: len(executed),
		RequestsUsed: totals.requests, Counts: totals.counts, Outcomes: outcomes,
	}
	var data []byte
	var err error
	if pretty {
		data, err = json.MarshalIndent(doc, "", "  ")
	} else {
		data, err = json.Marshal(doc)
	}
	if err != nil {
		return nil, 2, errBatchInput
	}
	return append(data, '\n'), exit, nil
}

type publicOutcome struct {
	ActualReasonCode string              `json:"actual_reason_code"`
	ActualVerdict    decision.Verdict    `json:"actual_verdict"`
	CaseID           string              `json:"case_id"`
	CheckType        decision.Check      `json:"check_type,omitempty"`
	Confirmation     *publicConfirmation `json:"confirmation,omitempty"`
	DecisionFacts    publicFacts         `json:"decision_facts,omitempty"`
	Error            *publicAnalysis     `json:"error,omitempty"`
	ExpectationMatch bool                `json:"expectation_match"`
	ExpectedVerdict  decision.Verdict    `json:"expected_verdict"`
	RequestCount     int64               `json:"request_count"`
	Status           Status              `json:"status"`
	Timing           *publicAnalysis     `json:"timing,omitempty"`
	Verification     *publicVerification `json:"verification,omitempty"`
}

type publicConfirmation struct {
	Configured   bool    `json:"configured"`
	Reason       *string `json:"reason_code"`
	RequestCount int64   `json:"request_count"`
	Status       string  `json:"status"`
}

type publicAnalysis struct {
	DBMS         string `json:"dbms,omitempty"`
	Reason       string `json:"reason_code"`
	RequestCount int64  `json:"request_count"`
	SignatureID  string `json:"signature_id,omitempty"`
	Status       string `json:"status"`
}

type publicVerification struct {
	CheckType     string              `json:"check_type"`
	Confidence    *float64            `json:"confidence"`
	Evidence      *publicSimilarity   `json:"evidence"`
	Failures      []publicFailure     `json:"failures"`
	Observations  []publicObservation `json:"observations"`
	Reason        string              `json:"reason_code"`
	RequestCount  int64               `json:"request_count"`
	SchemaVersion int                 `json:"schema_version"`
	Verdict       decision.Verdict    `json:"verdict"`
}

type publicFailure struct {
	Elapsed *float64 `json:"elapsed"`
	Reason  string   `json:"error"`
	Kind    string   `json:"kind"`
}

type publicSimilarity struct {
	BaselineFalse float64 `json:"baseline_false_similarity"`
	BaselineTrue  float64 `json:"baseline_true_similarity"`
	TrueFalse     float64 `json:"true_false_similarity"`
}

type publicObservation struct {
	BodyDigest string  `json:"body_digest"`
	BodySize   int64   `json:"body_size"`
	Elapsed    float64 `json:"elapsed"`
	Kind       string  `json:"kind"`
	StatusCode int     `json:"status_code"`
	Truncated  bool    `json:"truncated"`
}

func projectOutcome(record Record, match bool, status Status) publicOutcome {
	r := record.Decision
	o := publicOutcome{
		CaseID: record.CaseID, ExpectedVerdict: record.Expected, ActualVerdict: r.Verdict,
		ActualReasonCode: r.Reason, RequestCount: r.RequestCount, ExpectationMatch: match, Status: status,
		DecisionFacts: projectFacts(r.Facts),
	}
	switch r.Check {
	case decision.Boolean:
		o.Confirmation = &publicConfirmation{Status: "not_configured"}
		if c := r.Confirmation; c != nil {
			*o.Confirmation = publicConfirmation{c.Configured, c.Reason, c.RequestCount, c.Status}
		}
		o.Verification = projectVerification(r.Verification)
	case decision.Time:
		t := r.Timing
		o.CheckType = r.Check
		o.Timing = &publicAnalysis{Reason: t.Reason, RequestCount: t.RequestCount, Status: t.Status}
	case decision.Error:
		e := r.Error
		o.CheckType = r.Check
		o.Error = &publicAnalysis{DBMS: e.DBMS, Reason: e.Reason, RequestCount: e.RequestCount, SignatureID: e.SignatureID, Status: e.Status}
	}
	return o
}

func projectVerification(v *decision.Verification) *publicVerification {
	out := &publicVerification{
		SchemaVersion: BatchVersion, CheckType: "sqli_boolean",
		Verdict: v.Verdict, Reason: v.Reason, RequestCount: v.RequestCount, Confidence: v.Confidence,
		Observations: make([]publicObservation, 0, len(v.Observations)),
		Failures:     make([]publicFailure, 0, len(v.Failures)),
	}
	if e := v.Evidence; e != nil {
		out.Evidence = &publicSimilarity{
			BaselineFalse: e.BaselineFalse, BaselineTrue: e.BaselineTrue, TrueFalse: e.TrueFalse,
		}
	}
	for _, o := range v.Observations {
		out.Observations = append(out.Observations, publicObservation{
			BodyDigest: o.BodyDigest, BodySize: o.BodySize, Elapsed: o.Elapsed,
			Kind: o.Kind, StatusCode: o.StatusCode, Truncated: o.Truncated,
		})
	}
	for _, f := range v.Failures {
		out.Failures = append(out.Failures, publicFailure{Elapsed: f.Elapsed, Reason: f.Reason, Kind: f.Kind})
	}
	return out
}

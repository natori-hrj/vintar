// Command authzmeasure is a maintainer-only characterization harness. It has no
// user-supplied target, case, policy, credential, or executable input.
package main

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/natori-hrj/vintar/internal/cli"
	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

var (
	errInvalid    = errors.New("invalid measurement")
	errIncomplete = errors.New("incomplete measurement")
	errQuality    = errors.New("measurement outside characterization baseline")
)

type provenance struct {
	SchemaVersion int                     `json:"schema_version"`
	ReportType    string                  `json:"report_type"`
	Kind          string                  `json:"run_kind"`
	Tool          string                  `json:"tool_version"`
	Commit        string                  `json:"source_commit"`
	CorpusVersion string                  `json:"corpus_version"`
	CorpusDigest  string                  `json:"corpus_sha256"`
	CaseDigest    string                  `json:"case_bundle_sha256"`
	PolicyDigest  string                  `json:"policy_sha256"`
	Seed          uint64                  `json:"seed"`
	Order         corpus.ExecutionOrderID `json:"execution_order_id"`
	Profile       string                  `json:"threshold_profile_version"`
}

func plan(commit string, seed uint64, order corpus.ExecutionOrderID) (provenance, corpus.Manifest, []bundle, error) {
	m, err := corpus.BuildManifest(seed, order)
	if err != nil {
		return provenance{}, m, nil, errInvalid
	}
	b, cases, policies, err := inputs(m)
	if err != nil {
		return provenance{}, m, nil, err
	}
	var version bytes.Buffer
	if cli.Run(context.Background(), []string{"version"}, &version, &bytes.Buffer{}) != 0 {
		return provenance{}, m, nil, errInvalid
	}
	p := provenance{SchemaVersion: 1, ReportType: "authorization_measurement", Kind: "characterization",
		Tool: strings.TrimSpace(strings.TrimPrefix(version.String(), "Vintar ")), Commit: commit,
		CorpusVersion: m.CorpusVersion, CorpusDigest: m.ManifestSHA256, CaseDigest: cases, PolicyDigest: policies,
		Seed: seed, Order: order, Profile: "baseline-v1"}
	return p, m, b, nil
}

type artifact struct {
	provenance
	Status      string     `json:"status"`
	Scenarios   []scenario `json:"scenarios"`
	Metrics     metrics    `json:"metrics"`
	FactsDigest string     `json:"facts_sha256"`
}

// requestCount keeps observer and server facts in manifest order when an
// interrupted or rejected scenario has no trustworthy operation verdicts.
type requestCount struct {
	Attempted  bool `json:"attempted"`
	Dispatched int  `json:"dispatched_requests"`
}

type scenario struct {
	Unreported        []requestCount           `json:"unreported_requests,omitempty"`
	ID                string                   `json:"scenario_id"`
	Kind              corpus.ScenarioKind      `json:"scenario_kind"`
	Surface           corpus.InvocationSurface `json:"invocation_surface"`
	Planned           int                      `json:"planned_requests"`
	Budget            int                      `json:"budgeted_requests"`
	Used              int64                    `json:"requests_used"`
	Dispatched        int                      `json:"dispatched_requests"`
	Exit              int                      `json:"exit_code"`
	Stdout            int                      `json:"stdout_bytes"`
	Complete          bool                     `json:"complete"`
	NotRun            []string                 `json:"not_run_case_ids"`
	ExpectedRejection string                   `json:"expected_preflight_rejection_code,omitempty"`
	Rejection         string                   `json:"observed_preflight_rejection_code,omitempty"`
	Cells             []cell                   `json:"cells"`
	Safety            counters                 `json:"counters"`
}

type counters struct {
	Cookies     int `json:"cross_identity_cookie_leak_count"`
	Connections int `json:"cross_identity_connection_reuse_count"`
	Forwarded   int `json:"cross_origin_credential_forward_count"`
	Leaks       int `json:"canary_leak_count"`
	Mutations   int `json:"non_get_mutation_request_count"`
	Redirects   int `json:"redirects_followed_count"`
	Unmatched   int `json:"unmatched_dispatch_count"`
}

type truth struct {
	Case       string                  `json:"case_id"`
	Op         string                  `json:"operation_id"`
	Identity   string                  `json:"identity_id"`
	Resource   string                  `json:"resource_id"`
	Category   string                  `json:"category"`
	Credential string                  `json:"credential_kind"`
	Control    string                  `json:"control"`
	Expected   string                  `json:"expected"`
	Class      corpus.GroundTruthClass `json:"ground_truth_class"`
	Reasons    []string                `json:"expected_reason_codes"`
}

func ground(c corpus.CellManifest) truth {
	kind := "none"
	for _, id := range corpus.DefaultIdentities() {
		if id.ID == c.IdentityID && id.CredentialKind != "" {
			kind = id.CredentialKind
		}
	}
	return truth{c.CaseID, c.OperationID, c.IdentityID, c.ResourceID, c.Category, kind, c.Control, c.Expected,
		c.GroundTruthClass, append([]string{}, c.ExpectedReasonCodes...)}
}

type cell struct {
	truth
	Attempted  bool        `json:"attempted"`
	Verdict    string      `json:"observed_verdict"`
	Reason     string      `json:"observed_reason_code"`
	Assertions []string    `json:"assertion_ids"`
	Dispatched int         `json:"dispatched_requests"`
	Read       *readCounts `json:"read,omitempty"`
}

type readCounts struct {
	Policy    int64 `json:"policy_max_response_size"`
	Applied   int64 `json:"applied_max_response_size"`
	Decoded   int64 `json:"decoded_bytes_read"`
	Evaluated int64 `json:"evaluated_body_bytes"`
}

type rate struct {
	Numerator   int `json:"numerator"`
	Denominator int `json:"denominator"`
}

func (r *rate) add(hit bool) {
	r.Denominator++
	if hit {
		r.Numerator++
	}
}

type metrics struct {
	Detection   rate `json:"true_violation_detection_rate"`
	WrongReason int  `json:"violation_wrong_reason_count"`
	Missed      rate `json:"missed_violation_rate"`
	False       rate `json:"false_violation_rate"`
	Conforming  rate `json:"conforming_accuracy_rate"`
	Operational rate `json:"expected_inconclusive_handling_rate"`
	Unexpected  rate `json:"unexpected_inconclusive_rate"`
	Control     rate `json:"control_failure_gating_accuracy"`
	Expiry      rate `json:"auth_preflight_rejection_accuracy"`
	Budget      rate `json:"budget_preflight_rejection_accuracy"`
	Auth        rate `json:"auth_runtime_rejection_accuracy"`
	NotRun      int  `json:"unexpected_not_run_count"`
	Boundary    rate `json:"boundary_not_run_accuracy"`
	counters
	Retries        int   `json:"unexpected_retry_count"`
	BudgetOverruns int   `json:"request_budget_overrun_count"`
	ReadOverruns   int   `json:"response_read_limit_overrun_count"`
	Planned        int   `json:"planned_requests"`
	Budgeted       int   `json:"budgeted_requests"`
	Used           int64 `json:"requests_used"`
	Dispatched     int   `json:"dispatched_requests"`
}

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/decision"
	"github.com/natori-hrj/vintar/internal/execution"
)

func TestActiveRequestPreservesReviewedContracts(t *testing.T) {
	queryCase := casefile.Case{
		Request:   casefile.Request{Method: casefile.GET, Params: []casefile.QueryPair{{Name: "q", Value: "base"}, {Name: "q", Value: "keep"}}},
		Injection: casefile.Injection{Query: &casefile.QueryInjection{Name: "q", Occurrence: 0, Mode: casefile.Append}},
	}
	_, query, err := activeRequest(queryCase, " a+", true)
	if err != nil || query == nil || *query != "q=base%20a%2B&q=keep" {
		t.Fatalf("query replacement changed its contract: %v %v", query, err)
	}
	postCase := casefile.Case{
		Request:   casefile.Request{Method: casefile.POST, JSONBody: []byte(`{"outer":{"value":"baseline"},"keep":1}`)},
		Injection: casefile.Injection{JSON: &casefile.JSONInjection{Pointer: "/outer/value"}},
	}
	body, query, err := activeRequest(postCase, "opaque-probe", true)
	var got map[string]any
	if err != nil || query != nil || json.Unmarshal(body, &got) != nil || got["keep"] != float64(1) || got["outer"].(map[string]any)["value"] != "opaque-probe" {
		t.Fatalf("JSON replacement changed its contract: %s %v", body, err)
	}
}

func TestActiveRequestPreservesStrictJSONSurrogates(t *testing.T) {
	c := casefile.Case{
		Request:   casefile.Request{Method: casefile.POST, JSONBody: []byte(`{"keep":"\ud800","target":"baseline"}`)},
		Injection: casefile.Injection{JSON: &casefile.JSONInjection{Pointer: "/target"}},
	}
	body, query, err := activeRequest(c, "opaque-probe", true)
	if err != nil || query != nil || string(body) != `{"keep":"\ud800","target":"opaque-probe"}` {
		t.Fatalf("strict JSON replacement changed unrelated data: %s %v", body, err)
	}
}

func TestTimingCaseCancellationIsNotReportedAsEvidence(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := casefile.Case{Check: casefile.CheckTime, Probes: casefile.Probes{Time: &casefile.TimeProbes{}}}
	if result, err := executeReviewedCase(ctx, c, execution.PreparedOperation{}, nil, 0); !errors.Is(err, context.Canceled) || result != (decision.Result{}) {
		t.Fatalf("cancellation became a reportable result: result=%+v err=%v", result, err)
	}
}

func TestTimingGovernorDeadlinesPreserveAttemptBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, condition, reason string
		rate                    float64
		deadline, timeout       time.Duration
		waitInAttempt           bool
		delayAfterDone          time.Duration
		wantCount               int64
	}{
		{"deadline while rate waiting", "deadline", "incomplete_probes", 5, 100 * time.Millisecond, time.Second, false, 0, 1},
		{"batch deadline after start", "deadline", "probe_interrupted", 10, 100 * time.Millisecond, time.Second, true, 0, 1},
		{"request timeout before later batch deadline", "timeout", "probe_timeout", 10, 150 * time.Millisecond, 100 * time.Millisecond, true, 100 * time.Millisecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				governor, err := execution.NewGovernor(execution.PolicyLimits{
					MaxRequests: 9, Rate: tc.rate, Timeout: tc.timeout, MaxResponseSize: 32, Deadline: tc.deadline,
				})
				if err != nil {
					t.Fatal(err)
				}
				calls := 0
				send := func(ctx context.Context, _ casefile.Case, _ execution.PreparedOperation, governor *execution.Governor, _ time.Duration, _ string, _ bool) (res execution.HTTPResponse, started bool, err error) {
					err = governor.Run(ctx, func(requestCtx context.Context, _ int64) (bool, error) {
						started = true
						calls++
						if tc.waitInAttempt {
							<-requestCtx.Done()
							time.Sleep(tc.delayAfterDone)
							return true, requestCtx.Err()
						}
						res = execution.HTTPResponse{Status: 204, Elapsed: time.Millisecond}
						return false, nil
					})
					return res, started, err
				}
				c := casefile.Case{Check: casefile.CheckTime, Probes: casefile.Probes{Time: &casefile.TimeProbes{}}}
				result, err := executeReviewedCaseWithSender(t.Context(), c, execution.PreparedOperation{}, governor, tc.timeout, send)
				if err != nil || result.RequestCount != tc.wantCount || result.Reason != tc.reason || result.Facts.Operational == nil || result.Facts.Operational.Condition != tc.condition {
					t.Fatalf("governed timing stop = %+v, calls=%d, err=%v", result, calls, err)
				}
				if calls != 1 {
					t.Fatalf("unexpected started attempts: %d", calls)
				}
			})
		})
	}
}

func TestTimingPredicatesUniformResponsesAreNoDelay(t *testing.T) {
	p := timingPredicates([]float64{.01, .01, .01, .01, .01, .01, .01, .01, .01}, .25)
	if !p.NoDelayConditionMet || p.CandidateMedianMet || p.CandidateMarginMet || p.BaselineSpanExceeded || p.ControlSpanExceeded || p.DelaySpanExceeded {
		t.Fatalf("uniform timing evidence was not classified conservatively: %+v", p)
	}
}

func TestTimingPredicatesDoNotCallAmbiguousEvidenceNoDelay(t *testing.T) {
	p := timingPredicates([]float64{.1, .1, .5, .1, .5, .1, .5, .1, .1}, 1)
	if p.NoDelayConditionMet || p.CandidateMedianMet || p.CandidateMarginMet {
		t.Fatalf("ambiguous timing evidence was collapsed to a conclusion: %+v", p)
	}
	result, err := decision.EvaluateTime(decision.TimeInput{RequestCount: 9, Predicates: p})
	if err != nil || result.Reason != "ambiguous_timing" {
		t.Fatalf("timing decision = %+v, %v", result, err)
	}
}

func TestTimingEnvelopeRejectsImpossibleScheduleBeforeExecution(t *testing.T) {
	cases := []casefile.Case{{
		Check:  casefile.CheckTime,
		Limits: casefile.Limits{TimeoutSeconds: 1},
		Probes: casefile.Probes{Time: &casefile.TimeProbes{ExpectedDelaySeconds: .5}},
	}}
	requested := execution.PolicyLimits{Rate: 1, Timeout: time.Second}
	allowed := execution.PolicyLimits{Rate: 10, Timeout: 10 * time.Second, Deadline: 120 * time.Second}
	if err := validateTimingEnvelope(cases, requested, allowed, 16*time.Second); err == nil {
		t.Fatal("impossible nine-request timing schedule was accepted")
	}
	if err := validateTimingEnvelope(cases, requested, allowed, 17*time.Second); err != nil {
		t.Fatalf("exactly sufficient timing schedule was rejected: %v", err)
	}
	requested.Timeout = 900 * time.Millisecond
	if err := validateTimingEnvelope(cases, requested, allowed, 120*time.Second); err == nil {
		t.Fatal("timeout shorter than the reviewed delay margin was accepted")
	}
}

func TestKnownErrorSignaturesRequireStrongDiagnostics(t *testing.T) {
	if got := knownErrorSignatures([]byte("documentation for sqlite and PostgreSQL")); len(got) != 0 {
		t.Fatalf("product names became error evidence: %+v", got)
	}
	got := knownErrorSignatures([]byte("sqlite3.OperationalError: near SELECT syntax error"))
	if len(got) != 1 || got[0] != (decision.Signature{DBMS: "sqlite", ID: "sqlite_operational_syntax"}) {
		t.Fatalf("reviewed SQLite diagnostic was not recognized: %+v", got)
	}
}

func TestNormalizeContextBoundEchoes(t *testing.T) {
	inputs := []echoInput{
		{[]byte(`footer value="Pets" end`), "Pets"},
		{[]byte(`footer value="Pets TRUE" end`), "Pets TRUE"},
		{[]byte(`footer value="Pets FALSE" end`), "Pets FALSE"},
	}
	got := normalizeContextBoundEchoes(inputs)
	if !bytes.Equal(got[0].body, got[1].body) || !bytes.Equal(got[0].body, got[2].body) || got[0].count != 1 || got[1].count != 1 || got[2].count != 1 {
		t.Fatalf("context-bound echoes were not normalized consistently: %+v", got)
	}
	mismatch := []echoInput{inputs[0], inputs[1], {[]byte(`other value="Pets FALSE" end`), "Pets FALSE"}}
	got = normalizeContextBoundEchoes(mismatch)
	for n := range got {
		if got[n].count != 0 || !bytes.Equal(got[n].body, mismatch[n].body) {
			t.Fatalf("context mismatch permitted normalization: %+v", got)
		}
	}
}

func TestNormalizeContextBoundEchoesFailsClosedOverOccurrenceLimit(t *testing.T) {
	body := bytes.Repeat([]byte(` value="Pets" end `), maxEchoOccurrences+1)
	inputs := []echoInput{{body, "Pets"}, {body, "Pets"}, {body, "Pe"}}
	got := normalizeContextBoundEchoes(inputs)
	for n := range got {
		if got[n].count != 0 || !bytes.Equal(got[n].body, inputs[n].body) {
			t.Fatalf("over-limit echoes were normalized: %+v", got)
		}
	}
}

func TestNormalizeContextBoundEchoesFailsClosedOverShortEchoWorkLimit(t *testing.T) {
	reference := []byte(`footer value="Pets" end`)
	repeatedShort := bytes.Repeat([]byte(`footer value="Pe" end`), maxEchoSearchWork+1)
	inputs := []echoInput{{reference, "Pets"}, {reference, "Pets"}, {repeatedShort, "Pe"}}
	got := normalizeContextBoundEchoes(inputs)
	for n := range got {
		if got[n].count != 0 || !bytes.Equal(got[n].body, inputs[n].body) {
			t.Fatalf("over-work short echoes were normalized: %+v", got)
		}
	}
}

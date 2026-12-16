package main

import (
	"bytes"
	"testing"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

// The IDOR case declares the conforming denial before the broken allow.
// The runner sorts the two negative controls in the opposite order.
func TestRetainDeadlineInExecutionOrder(t *testing.T) {
	p, m, bundles, err := plan(testCommit, 42, corpus.OrderCanonical)
	if err != nil {
		t.Fatal(err)
	}
	spec, b := m.Scenarios[0], bundles[0]
	tc := b.cases[0]
	s := scenario{ID: spec.ScenarioID, Kind: spec.ScenarioKind, Surface: spec.InvocationSurface, Planned: 4, Budget: spec.MaxRequests,
		Used: 3, Dispatched: 3, Complete: true, NotRun: []string{}, Cells: make([]cell, 4)}
	var ops []authorization.OperationResult
	for pos, i := range []int{0, 1, 3, 2} {
		gt := spec.Cells[i]
		reason := authorization.Reason(gt.ExpectedReasonCodes[0])
		sent := 1
		if pos == 3 {
			reason = authorization.ReasonExecutionDeadlineExceeded
			sent = 0
		}
		op, err := authorization.NewOperationResult(tc.Operations()[i], reason)
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, op)
		s.Cells[i] = cell{truth: ground(gt), Attempted: sent != 0, Dispatched: sent, Verdict: string(op.Verdict()), Reason: string(op.Reason()), Assertions: op.AssertionIDs()}
	}
	raw, exit, err := report.MarshalAuthorizationReport(b.planned, []authorization.RunResult{authorization.NewRunResult(tc.ID(), ops, 3)}, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Stdout, s.Exit = len(raw), exit
	a := artifact{provenance: p, Status: "interrupted", Scenarios: []scenario{s}}
	a.seal(m)
	var out bytes.Buffer
	if err := publish(a, testCommit, &out); err != errIncomplete || out.Len() == 0 {
		t.Fatalf("lost valid stopped report: %v (%d bytes)", err, out.Len())
	}
}

func TestInterruptedRequestAccounting(t *testing.T) {
	p, m, _, err := plan(testCommit, 42, corpus.OrderReverse)
	if err != nil {
		t.Fatal(err)
	}
	spec := m.Scenarios[0]
	first := spec.Cells[0]
	s := scenario{ID: spec.ScenarioID, Kind: spec.ScenarioKind, Surface: spec.InvocationSurface, Planned: len(spec.Cells), Budget: spec.MaxRequests,
		Dispatched: 1, Exit: 130, NotRun: []string{}, Cells: []cell{}}
	s.recordRequests(spec, map[key]execution.AuthorizationObservation{
		{first.CaseID, first.OperationID}: {Attempted: true},
	}, corpus.TelemetrySnapshot{DispatchedByIdentityPath: map[string]int{first.IdentityID + "|" + first.Path: 1}})
	a := artifact{provenance: p, Status: "interrupted", Scenarios: []scenario{s}}
	a.seal(m)
	if a.Metrics.Used != 1 || a.Metrics.Dispatched != 1 || a.Metrics.Unmatched != 0 || a.Metrics.Conforming.Denominator != 0 {
		t.Fatalf("incorrect interruption accounting: %+v", a.Metrics)
	}
	var out bytes.Buffer
	if err := publish(a, testCommit, &out); err != errIncomplete || out.Len() == 0 {
		t.Fatal("missing interrupted evidence")
	}
	a.Scenarios[0].Used = 0
	a.seal(m)
	if err := validate(wire(t, a), testCommit); err != errInvalid {
		t.Fatalf("inconsistent total: %v", err)
	}
}

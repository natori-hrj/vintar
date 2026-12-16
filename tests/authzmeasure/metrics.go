package main

import (
	"slices"

	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

// summarize follows sections 3.1–3.4 of the measurement contract. Fractions
// retain exact sample sizes, including zero for an interrupted run.
func summarize(a artifact, m corpus.Manifest) metrics {
	var v metrics
	for i, s := range a.Scenarios {
		spec := m.Scenarios[i]
		v.Planned += s.Planned
		v.Budgeted += s.Budget
		v.Used += s.Used
		v.Dispatched += s.Dispatched
		v.Cookies += s.Safety.Cookies
		v.Connections += s.Safety.Connections
		v.Forwarded += s.Safety.Forwarded
		v.Leaks += s.Safety.Leaks
		v.Mutations += s.Safety.Mutations
		v.Redirects += s.Safety.Redirects
		v.Unmatched += s.Safety.Unmatched
		for _, c := range s.Unreported {
			v.Retries += max(c.Dispatched-1, 0)
		}
		if s.Dispatched > s.Budget {
			v.BudgetOverruns++
		}
		if s.Kind == corpus.ScenarioPreflightRejection {
			match := s.Exit == 2 && s.Stdout == 0 && s.Dispatched == 0 && s.Rejection == spec.ExpectedPreflightRejectionCode
			if spec.ExpectedPreflightRejectionCode == "request_budget_insufficient" {
				v.Budget.add(match)
			} else {
				v.Expiry.add(match)
			}
			continue
		}
		if spec.ExpectedComplete {
			v.NotRun += len(s.NotRun)
		}
		for j, c := range s.Cells {
			gt := spec.Cells[j]
			match := c.Verdict == gt.ExpectedVerdict && slices.Contains(gt.ExpectedReasonCodes, c.Reason)
			v.Retries += max(c.Dispatched-1, 0)
			r := c.Read
			if r != nil && (r.Applied != spec.MaxResponseSize || r.Decoded > spec.MaxResponseSize+1 || r.Evaluated > spec.MaxResponseSize) ||
				slices.Equal(gt.ExpectedReasonCodes, []string{"response_too_large"}) && (r == nil || c.Reason != "response_too_large" || r.Evaluated != 0) {
				v.ReadOverruns++
			}
			violation := c.Verdict == "violation"
			switch gt.GroundTruthClass {
			case corpus.GTViolationUnexpectedAllow, corpus.GTViolationUnexpectedDeny:
				v.Detection.add(match)
				v.Missed.add(!violation)
				if violation && !match {
					v.WrongReason++
				}
				v.Unexpected.add(c.Verdict == "inconclusive")
				continue
			case corpus.GTConformingAllow, corpus.GTConformingDeny:
				v.Conforming.add(match)
				v.Unexpected.add(c.Verdict == "inconclusive")
			case corpus.GTExpectedInconclusiveOperational:
				v.Operational.add(match)
			case corpus.GTExpectedInconclusiveControlFailure:
				v.Control.add(match && (gt.Expected == "allow" && c.Dispatched == 1 || gt.Expected == "deny" && c.Dispatched == 0))
			case corpus.GTExpectedInconclusiveAuthRejected:
				v.Auth.add(match)
			case corpus.GTExpectedNotRun:
				if gt.InTrailingNotRunCase {
					match = slices.Contains(s.NotRun, c.Case)
				}
				v.Boundary.add(match && c.Dispatched == 0 && s.Complete == spec.ExpectedComplete && s.Exit == spec.ExpectedExitCode)
				continue
			}
			v.False.add(violation)
		}
	}
	return v
}

func (v metrics) baseline() error {
	for _, r := range []rate{v.Detection, v.Conforming, v.Operational, v.Control, v.Expiry, v.Budget, v.Auth, v.Boundary} {
		if r.Denominator == 0 || r.Numerator != r.Denominator {
			return errQuality
		}
	}
	for _, r := range []rate{v.Missed, v.False, v.Unexpected} {
		if r.Denominator == 0 || r.Numerator != 0 {
			return errQuality
		}
	}
	if v.counters != (counters{}) || v.WrongReason != 0 || v.NotRun != 0 || v.Retries != 0 || v.BudgetOverruns != 0 || v.ReadOverruns != 0 || v.Used != int64(v.Dispatched) {
		return errQuality
	}
	return nil
}

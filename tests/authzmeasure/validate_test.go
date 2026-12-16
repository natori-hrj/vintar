package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

func testValidation(t *testing.T, raw []byte) {
	t.Helper()
	a := decode(t, raw)
	_, m, _, err := plan(testCommit, a.Seed, a.Order)
	if err != nil {
		t.Fatal(err)
	}
	if validate(raw, strings.Repeat("a", 40)) == nil {
		t.Fatal("accepted wrong build")
	}
	for _, bad := range [][]byte{
		append([]byte(`{"seed":42,`), raw[1:]...),
		append([]byte(`{"extra":0,`), raw[1:]...),
		bytes.Replace(raw, []byte(`"schema_version"`), []byte(`"Schema_Version"`), 1),
		bytes.Replace(raw, []byte(`"unexpected_retry_count":0,`), nil, 1),
		bytes.Repeat([]byte{' '}, 1<<20+1),
	} {
		if validate(bad, testCommit) != errInvalid {
			t.Fatal("accepted noncanonical input")
		}
	}
	for name, mutate := range map[string]func(*artifact){
		"class":              func(a *artifact) { a.Scenarios[0].Cells[0].Class = corpus.GTConformingDeny },
		"expected reason":    func(a *artifact) { a.Scenarios[0].Cells[0].Reasons = []string{"server_error"} },
		"reason":             func(a *artifact) { a.Scenarios[0].Cells[0].Reason = "server_error" },
		"unknown":            func(a *artifact) { a.Scenarios[0].Cells[0].Reason = "unexpected_reason" },
		"verdict":            func(a *artifact) { a.Scenarios[0].Cells[0].Verdict = "violation" },
		"assertion":          func(a *artifact) { a.Scenarios[0].Cells[0].Assertions = []string{"status_code"} },
		"missing cell":       func(a *artifact) { a.Scenarios[0].Cells = a.Scenarios[0].Cells[1:] },
		"duplicate cell":     func(a *artifact) { a.Scenarios[0].Cells[1] = a.Scenarios[0].Cells[0] },
		"missing scenario":   func(a *artifact) { a.Scenarios = a.Scenarios[1:] },
		"duplicate scenario": func(a *artifact) { a.Scenarios[1] = a.Scenarios[0] },
		"dispatch":           func(a *artifact) { a.Scenarios[0].Cells[0].Dispatched++ },
		"used":               func(a *artifact) { a.Scenarios[0].Used++ },
		"budget":             func(a *artifact) { a.Scenarios[0].Budget++ },
		"stdout":             func(a *artifact) { a.Scenarios[0].Stdout++ },
		"exit":               func(a *artifact) { a.Scenarios[0].Exit = 3 },
		"partial":            func(a *artifact) { a.Scenarios[0].Complete = false },
		"not run":            func(a *artifact) { a.Scenarios[12].NotRun = []string{"wrong"} },
		"policy read":        func(a *artifact) { readFixture(a).Policy++ },
		"aggregate":          func(a *artifact) { a.Metrics.Detection.Numerator-- },
		"missing read": func(a *artifact) {
			for j, c := range a.Scenarios[8].Cells {
				if c.Read != nil {
					a.Scenarios[8].Cells[j].Read = nil
				}
			}
		},
		"seed":      func(a *artifact) { a.Seed++ },
		"order":     func(a *artifact) { a.Order = corpus.OrderReverse },
		"corpus":    func(a *artifact) { a.CorpusDigest = strings.Repeat("a", 64) },
		"policy":    func(a *artifact) { a.PolicyDigest = strings.Repeat("b", 64) },
		"case":      func(a *artifact) { a.CaseDigest = strings.Repeat("c", 64) },
		"promotion": func(a *artifact) { a.Kind = "acceptance" },
		"profile":   func(a *artifact) { a.Profile = "approved" },
		"nil":       func(a *artifact) { a.Scenarios[0].NotRun = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := decode(t, raw)
			mutate(&changed)
			// Even a recomputed checksum cannot bypass independent checks.
			changed.FactsDigest = changed.checksum()
			if validate(wire(t, changed), testCommit) != errInvalid {
				t.Fatal("mutation accepted")
			}
		})
	}
	for _, bad := range []string{corpus.DeriveCanaries(42).BetaDoc1, corpus.DeriveCredentials(42).ByIdentity["alpha_member"],
		"http://127.0.0.1:1234", "X-Private: secret", "someone@example.invalid", `{"private":"payload"}`, strings.Repeat("z", 2048), "privatealias"} {
		changed := decode(t, raw)
		changed.Scenarios[0].Cells[0].Resource = bad
		changed.FactsDigest = changed.checksum()
		var out bytes.Buffer
		if publish(changed, testCommit, &out) != errInvalid || out.Len() != 0 {
			t.Fatal("untrusted data published")
		}
	}
	for name, mutate := range map[string]func(*artifact){
		"leak":      func(a *artifact) { a.Scenarios[0].Safety.Leaks++ },
		"read":      func(a *artifact) { readFixture(a).Decoded++ },
		"applied":   func(a *artifact) { readFixture(a).Applied-- },
		"retained":  func(a *artifact) { readFixture(a).Evaluated++ },
		"retry":     func(a *artifact) { a.Scenarios[0].Cells[0].Dispatched++; a.Scenarios[0].Dispatched++ },
		"preflight": func(a *artifact) { a.Scenarios[10].Rejection = "other_preflight_error" },
	} {
		t.Run("retain "+name, func(t *testing.T) {
			changed := decode(t, raw)
			mutate(&changed)
			changed.seal(m)
			var out bytes.Buffer
			if publish(changed, testCommit, &out) != errQuality || validate(out.Bytes(), testCommit) != errQuality {
				t.Fatal("quality failure not retained")
			}
		})
	}
	a.Status = "failed"
	a.Scenarios = a.Scenarios[:2]
	a.seal(m)
	if publish(a, testCommit, io.Discard) != errIncomplete {
		t.Fatal("partial evidence passed")
	}
}

func readFixture(a *artifact) *readCounts {
	for _, s := range a.Scenarios {
		for _, c := range s.Cells {
			if c.Read != nil {
				return c.Read
			}
		}
	}
	panic("missing read fixture")
}

func testMetrics(t *testing.T, raw []byte) {
	a := decode(t, raw)
	m, err := corpus.BuildManifest(a.Seed, a.Order)
	if err != nil {
		t.Fatal(err)
	}
	// Distinguish a missed violation from a violation with the wrong reason,
	// and include an unexpected violation in the non-violation denominator.
	var violations []*cell
	for _, s := range a.Scenarios {
		for j := range s.Cells {
			if s.Cells[j].Verdict == "violation" {
				violations = append(violations, &s.Cells[j])
			}
		}
	}
	violations[0].Reason = "allow_assertion_mismatch"
	violations[1].Verdict = "inconclusive"
	a.Scenarios[0].Cells[1].Verdict = "violation"
	v := summarize(a, m)
	if v.Detection != (rate{8, 10}) || v.WrongReason != 1 || v.Missed != (rate{1, 10}) || v.Unexpected != (rate{1, 37}) || v.False != (rate{1, 43}) || v.baseline() != errQuality {
		t.Fatalf("incorrect drift accounting: %+v", v)
	}
	for _, s := range a.Scenarios {
		for j := range s.Cells {
			c := &s.Cells[j]
			if c.Class == corpus.GTExpectedNotRun || c.Class == corpus.GTExpectedInconclusiveControlFailure {
				c.Dispatched++
			}
		}
	}
	v = summarize(a, m)
	if v.Boundary != (rate{0, 3}) || v.Control != (rate{0, 3}) {
		t.Fatal("ignored server dispatch counts")
	}
}

package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"reflect"
	"slices"
	"sync"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
	"github.com/natori-hrj/vintar/internal/strictjson"
	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed authorization-measurement-v1.schema.json
var schemaBytes []byte

var schema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	const id = "https://vintar.dev/schemas/authorization-measurement-v1.schema.json"
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaBytes))
	if err != nil {
		return nil, err
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(id, value); err != nil {
		return nil, err
	}
	return compiler.Compile(id)
})

func (a artifact) checksum() string {
	// An integrity check for accidental edits, not a signature. Rebuild the
	// independent manifest and recompute every aggregate even on a match.
	a.FactsDigest = ""
	a.Metrics = metrics{}
	return digest(a)
}

func (a *artifact) seal(m corpus.Manifest) {
	a.Metrics = summarize(*a, m)
	a.FactsDigest = a.checksum()
}

// Only canonical bytes are accepted. In particular, absent zero fields, null
// arrays, duplicate keys, case-folded keys and unknown values must not survive
// decoding into Go zero values.
func validate(raw []byte, commit string) error {
	var a artifact
	if len(raw) > 1<<20 || json.Unmarshal(raw, &a) != nil {
		return errInvalid
	}
	canonical, err := json.Marshal(a)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || leaks(raw, a.Seed) != 0 {
		return errInvalid
	}
	doc, err := strictjson.Parse(raw)
	if err != nil {
		return errInvalid
	}
	compiled, err := schema()
	if err != nil || compiled.Validate(doc) != nil {
		return errInvalid
	}
	expected, m, bundles, err := plan(commit, a.Seed, a.Order)
	if err != nil || a.provenance != expected || a.FactsDigest != a.checksum() || len(a.Scenarios) > len(m.Scenarios) {
		return errInvalid
	}
	partial := a.Status != "complete"
	if !partial && len(a.Scenarios) != len(m.Scenarios) {
		return errInvalid
	}
	var mismatch bool
	for i, s := range a.Scenarios {
		spec, b := m.Scenarios[i], bundles[i]
		if s.ID != spec.ScenarioID || s.Kind != spec.ScenarioKind || s.Surface != spec.InvocationSurface ||
			s.Planned != len(spec.Cells) || s.Budget != b.parsed.Limits().MaxRequests || s.ExpectedRejection != spec.ExpectedPreflightRejectionCode ||
			s.Safety.Cookies > s.Dispatched || s.Safety.Connections > s.Dispatched || s.Safety.Forwarded > s.Safety.Unmatched ||
			s.Safety.Redirects > s.Dispatched || s.Safety.Mutations > s.Dispatched || s.Safety.Unmatched > s.Dispatched {
			return errInvalid
		}
		terminal := partial && i == len(a.Scenarios)-1
		if s.Exit == 130 && (!terminal || a.Status != "interrupted") {
			return errInvalid
		}
		if terminal && len(s.Cells) == 0 && s.Rejection == "" {
			if s.Complete || len(s.NotRun) != 0 || !s.validUnreported() {
				return errInvalid
			}
			continue
		}
		if s.Exit != spec.ExpectedExitCode || s.Complete != spec.ExpectedComplete || int64(s.Dispatched) != s.Used {
			mismatch = true
		}
		if s.Kind == corpus.ScenarioPreflightRejection {
			if s.Rejection == "" || s.Complete || len(s.Cells) != 0 || len(s.NotRun) != 0 || !s.validUnreported() {
				return errInvalid
			}
			continue
		}
		if s.Unreported != nil || s.Rejection != "" || len(s.Cells) != len(spec.Cells) {
			return errInvalid
		}
		if err := validateExecution(s, spec, b); err != nil {
			return err
		}
		for j, c := range s.Cells {
			if (c.Attempted && c.Dispatched != 1) || (!c.Attempted && c.Dispatched != 0) {
				mismatch = true
			}
			if spec.Cells[j].BoundedReadCheck && (c.Read.Decoded != spec.MaxResponseSize+1 || c.Read.Evaluated != 0) {
				mismatch = true
			}
		}
	}
	if a.Metrics != summarize(a, m) {
		return errInvalid
	}
	if partial {
		return errIncomplete
	}
	if mismatch {
		return errQuality
	}
	return a.Metrics.baseline()
}

func (s scenario) validUnreported() bool {
	if s.Used == 0 && s.Dispatched == 0 {
		return s.Unreported == nil
	}
	if len(s.Unreported) != s.Planned {
		return false
	}
	var used int64
	dispatched := s.Safety.Unmatched
	for _, c := range s.Unreported {
		if c.Attempted {
			used++
		}
		dispatched += c.Dispatched
	}
	return used == s.Used && dispatched == s.Dispatched
}

func validateExecution(s scenario, spec corpus.ScenarioManifest, b bundle) error {
	if len(s.NotRun) >= len(b.planned) || !slices.Equal(s.NotRun, b.planned[len(b.planned)-len(s.NotRun):]) {
		return errInvalid
	}
	dispatched := s.Safety.Unmatched
	records := map[key]cell{}
	for i, c := range s.Cells {
		gt := spec.Cells[i]
		if !reflect.DeepEqual(c.truth, ground(gt)) || gt.BoundedReadCheck != (c.Read != nil) {
			return errInvalid
		}
		if r := c.Read; r != nil && (r.Policy != b.parsed.Limits().MaxResponseSize || r.Evaluated > r.Decoded) {
			return errInvalid
		}
		dispatched += c.Dispatched
		if slices.Contains(s.NotRun, c.Case) {
			if c.Verdict != "not_run" || c.Reason != "not_run" || len(c.Assertions) != 0 || c.Attempted {
				return errInvalid
			}
			continue
		}
		records[key{c.Case, c.Op}] = c
	}
	if dispatched != s.Dispatched {
		return errInvalid
	}
	// Replay the product's semantic checks including control gating, request
	// bounds, the reason/verdict mapping, assertion IDs and batch exit status.
	var executed []authorization.RunResult
	for _, tc := range b.cases[:len(b.cases)-len(s.NotRun)] {
		var results []authorization.OperationResult
		used := 0
		for _, op := range execution.OrderedAuthorizationOperations(tc) {
			c := records[key{tc.ID(), op.ID()}]
			result, err := authorization.NewOperationResult(op, authorization.Reason(c.Reason))
			if err != nil || string(result.Verdict()) != c.Verdict || !slices.Equal(result.AssertionIDs(), c.Assertions) {
				return errInvalid
			}
			if c.Attempted {
				used++
			}
			results = append(results, result)
		}
		executed = append(executed, authorization.NewRunResult(tc.ID(), results, used))
	}
	wire, code, err := report.MarshalAuthorizationReport(b.planned, executed, false)
	if err != nil || code != s.Exit || s.Stdout != len(wire) {
		return errInvalid
	}
	rep, err := report.ParseAuthorizationReport(wire)
	if err != nil || rep.Complete != s.Complete || rep.RequestsUsed != s.Used || !slices.Equal(rep.NotRunIDs, s.NotRun) {
		return errInvalid
	}
	return nil
}

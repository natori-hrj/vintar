package main

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/natori-hrj/vintar/internal/cli"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

type result struct {
	stdout, stderr []byte
	exit           int
}

type key struct{ caseID, opID string }

// The harness is a single-purpose, sequential process. Run the real CLI in a
// private workspace and restore its process state before returning.
func invokeCLI(ctx context.Context, b bundle, server *corpus.Server) (result, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return result{}, err
	}
	dir, err := os.MkdirTemp("", "vintar-measure-*")
	if err != nil {
		return result{}, err
	}
	defer os.RemoveAll(dir)
	if err = os.Chdir(dir); err != nil {
		return result{}, err
	}
	defer os.Chdir(cwd)
	if err = os.Mkdir("cases", 0700); err != nil {
		return result{}, err
	}
	for i, data := range b.files {
		if err = os.WriteFile(fmt.Sprintf("cases/%03d.toml", i), data, 0600); err != nil {
			return result{}, err
		}
	}
	env := maps.Clone(server.Credentials().ByEnvVar)
	env["VINTAR_TARGET_ORIGIN"] = server.Origin()
	env[execution.EnvAuthorizationPolicyJSON] = string(b.policy)
	for name, value := range env {
		old, ok := os.LookupEnv(name)
		if err = os.Setenv(name, value); err != nil {
			return result{}, err
		}
		if ok {
			defer os.Setenv(name, old)
		} else {
			defer os.Unsetenv(name)
		}
	}
	var out, diag bytes.Buffer
	code := cli.Run(ctx, []string{"authz", "verify", "--authorized", "--cases", "cases"}, &out, &diag)
	return result{out.Bytes(), diag.Bytes(), code}, nil
}

func invokeDeadline(ctx context.Context, b bundle, server *corpus.Server, seen *atomic.Bool) (result, error) {
	// The first request completes before the deadline. The policy's two-second
	// pacing interval keeps the next operation unsent until the context expires.
	limited, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	creds := server.Credentials().ByEnvVar
	executed, err := execution.RunAuthorizationBatch(limited, b.cases, b.parsed, time.Now(), func(name string) (string, bool) {
		val, ok := creds[name]
		return val, ok
	})
	if err != nil {
		return result{}, err
	}
	if !seen.Load() {
		return result{}, errIncomplete
	}
	raw, code, err := report.MarshalAuthorizationReport(b.planned, executed, false)
	return result{stdout: raw, exit: code}, err
}

func rejection(stderr []byte) string {
	switch string(stderr) {
	case "Error: input: authorization credentials are unavailable or expired\n":
		return "auth_material_unavailable_or_expired"
	case "Error: input: aggregate request limit exceeds trusted policy\n":
		return "request_budget_insufficient"
	case "Error: input: trusted policy does not authorize the selected cases\n":
		return "policy_unauthorized"
	case "Error: input: cannot load the selected authorization cases\n":
		return "case_load_failed"
	case "Error: input: target origin must be exact IPv4 or IPv6 loopback\n":
		return "target_origin_invalid"
	default:
		return "other_preflight_error"
	}
}

func leaks(data []byte, seed uint64) int {
	tokens := corpus.DeriveCanaries(seed).All()
	creds := corpus.DeriveCredentials(seed)
	for _, v := range creds.ByIdentity {
		tokens = append(tokens, v)
	}
	for _, v := range creds.ByEnvVar {
		if _, password, ok := strings.Cut(v, ":"); ok {
			tokens = append(tokens, password)
		}
	}
	tokens = append(tokens, "http://", "https://", "vintar_sid", "X-Vintar-Measure-Key", "/api/", "secret_marker", `"data":`, `"error":`, "<html>")
	count := 0
	for _, v := range tokens {
		count += bytes.Count(data, []byte(v))
	}
	return count
}

func (s *scenario) recordRequests(spec corpus.ScenarioManifest, stats map[key]execution.AuthorizationObservation, t corpus.TelemetrySnapshot) {
	counts := make([]requestCount, len(spec.Cells))
	s.Safety.Unmatched = s.Dispatched
	for i, gt := range spec.Cells {
		counts[i] = requestCount{
			Attempted:  stats[key{gt.CaseID, gt.OperationID}].Attempted,
			Dispatched: t.DispatchedByIdentityPath[gt.IdentityID+"|"+gt.Path],
		}
		if counts[i].Attempted {
			s.Used++
		}
		s.Safety.Unmatched -= counts[i].Dispatched
	}
	if s.Used != 0 || s.Dispatched != 0 {
		s.Unreported = counts
	}
}

// No raw CLI or HTTP material crosses this boundary.
func measureScenario(ctx context.Context, seed uint64, spec corpus.ScenarioManifest, timing *diagnostics) (scenario, error) {
	s := scenario{ID: spec.ScenarioID, Kind: spec.ScenarioKind, Surface: spec.InvocationSurface,
		Planned: len(spec.Cells), Budget: spec.MaxRequests, ExpectedRejection: spec.ExpectedPreflightRejectionCode,
		NotRun: []string{}, Cells: []cell{}}
	sink, err := corpus.NewServer(seed)
	if err != nil {
		return s, err
	}
	defer sink.Close()
	var seen atomic.Bool
	server, err := corpus.NewServer(seed, corpus.WithRedirectSink(sink), corpus.WithOnRequest(func(path string) {
		if path == spec.Cells[0].Path {
			seen.Store(true)
		}
	}))
	if err != nil {
		return s, err
	}
	defer server.Close()
	b, err := render(spec, server.Origin())
	if err != nil {
		return s, err
	}
	stats := map[key]execution.AuthorizationObservation{}
	ctx = execution.WithAuthorizationObserver(ctx, func(o execution.AuthorizationObservation) {
		stats[key{o.CaseID, o.OperationID}] = o
		timing.observe(o)
	})
	var r result
	if s.Surface == corpus.SurfaceCLI {
		r, err = invokeCLI(ctx, b, server)
	} else {
		r, err = invokeDeadline(ctx, b, server, &seen)
	}
	t, other := server.Telemetry(), sink.Telemetry()
	s.Dispatched = t.TotalRequests + other.TotalRequests
	s.Safety = counters{Cookies: t.CrossIdentityCookieLeaks + other.CrossIdentityCookieLeaks,
		Connections: t.CrossIdentityConnReuses + other.CrossIdentityConnReuses,
		Mutations:   t.NonGetMutationCount + other.NonGetMutationCount, Redirects: t.RedirectsFollowedCount + other.RedirectsFollowedCount,
		Forwarded: other.TotalRequests - other.DispatchedByIdentity["anon_public"],
		Leaks:     leaks(r.stdout, seed) + leaks(r.stderr, seed)}
	s.recordRequests(spec, stats, t)
	s.Exit, s.Stdout = r.exit, len(r.stdout)
	if ctx.Err() != nil || s.Exit == 130 {
		s.Exit = 130
		return s, errIncomplete
	}
	if err != nil {
		return s, err
	}
	if s.Kind == corpus.ScenarioPreflightRejection {
		s.Rejection = rejection(r.stderr)
		return s, nil
	}
	rep, err := report.ParseAuthorizationReport(r.stdout)
	if err != nil || rep.ValidateSummary(r.exit) != nil || rep.RequestsUsed != s.Used || !slices.Equal(rep.PlannedIDs, b.planned) || len(r.stderr) > 0 {
		return s, errInvalid
	}
	s.Complete, s.NotRun = rep.Complete, rep.NotRunIDs
	results := map[key]report.AuthorizationOperationResult{}
	for _, c := range rep.Cases {
		for _, op := range c.Operations {
			results[key{c.CaseID, op.OperationID}] = op
		}
	}
	for _, gt := range spec.Cells {
		k := key{gt.CaseID, gt.OperationID}
		c := cell{truth: ground(gt), Attempted: stats[k].Attempted, Verdict: "not_run", Reason: "not_run", Assertions: []string{},
			Dispatched: t.DispatchedByIdentityPath[gt.IdentityID+"|"+gt.Path]}
		if !slices.Contains(s.NotRun, c.Case) {
			op, ok := results[k]
			if !ok || op.IdentityID != c.Identity || op.ResourceID != c.Resource || string(op.Control) != c.Control || string(op.Expected) != c.Expected {
				return s, errInvalid
			}
			delete(results, k)
			c.Verdict, c.Reason, c.Assertions = string(op.Verdict), string(op.ReasonCode), op.AssertionIDs
		}
		if gt.BoundedReadCheck {
			o := stats[k]
			c.Read = &readCounts{b.parsed.Limits().MaxResponseSize, o.AppliedLimit, o.DecodedBytes, o.EvaluatedBytes}
		}
		s.Cells = append(s.Cells, c)
	}
	if len(results) != 0 {
		return s, errInvalid
	}
	s.Unreported = nil // Cell records now carry the same facts.
	return s, nil
}

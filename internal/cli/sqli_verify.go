package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/decision"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
	"github.com/natori-hrj/vintar/internal/strictjson"
)

const (
	activeDefaultRequests = 48
	activeDefaultRate     = 2.0
	activeDefaultTimeout  = 10.0
	activeDefaultTime     = 45.0
	activeDefaultResponse = 1 << 20
)

type activeOptions struct {
	cases, target string
	authorized    bool
	pretty        bool
	requests      int
	rate, timeout float64
	timeDeadline  float64
	response      int64
}

func runSQLI(i invocation, args []string) int {
	const help = "Usage: vintar sqli COMMAND [OPTIONS]\n\nCommands:\n  generate  Generate reviewed Case Schema v2 files offline.\n  verify    Execute reviewed cases against an authorized loopback target.\n"
	if len(args) == 1 && isHelp(args[0]) {
		return writeText(i.stdout, i.stderr, help, 0)
	}
	if len(args) == 0 {
		return diagnostic(i.stderr, badUsage, "expected sqli generate or sqli verify; see vintar sqli --help")
	}
	switch args[0] {
	case "generate":
		i.command = command{name: "sqli generate", summary: "Generate reviewed Case Schema v2 files offline."}
		return runSQLIGenerate(i, args[1:])
	case "verify":
		i.command = command{name: "sqli verify", summary: "Execute reviewed cases against an authorized loopback target."}
		return runSQLIVerify(i, args[1:])
	default:
		return diagnostic(i.stderr, badUsage, "expected sqli generate or sqli verify; see vintar sqli --help")
	}
}

func runSQLIVerify(i invocation, args []string) int {
	o := activeOptions{requests: activeDefaultRequests, rate: activeDefaultRate, timeout: activeDefaultTimeout, timeDeadline: activeDefaultTime, response: activeDefaultResponse}
	fs := i.flags()
	fs.StringVar(&o.cases, "cases", "", "Workspace-relative reviewed case file or directory (required).")
	fs.BoolVar(&o.authorized, "authorized", false, "Confirm authorization to execute the reviewed cases.")
	fs.IntVar(&o.requests, "max-requests", o.requests, "Aggregate request limit (1 to 768).")
	fs.Float64Var(&o.rate, "rps", o.rate, "Shared requests per second (0.1 to 10).")
	fs.Float64Var(&o.timeout, "timeout", o.timeout, "Per-request timeout in seconds (0.1 to 60).")
	fs.Float64Var(&o.timeDeadline, "time-deadline", o.timeDeadline, "Timing-case deadline in seconds (0.1 to 120).")
	fs.Int64Var(&o.response, "max-response-size", o.response, "Decoded response cap in bytes (1 to 1048576).")
	fs.BoolVar(&o.pretty, "pretty", false, "Indent the JSON report.")
	if code, stop := i.parse(fs, args, 0); stop {
		return code
	}
	if o.cases == "" || !o.authorized {
		return diagnostic(i.stderr, badUsage, "--cases and --authorized are required.")
	}
	if o.requests < 1 || o.requests > 768 || invalidBound(o.rate, .1, 10) || invalidBound(o.timeout, .1, 60) || invalidBound(o.timeDeadline, .1, 120) || o.response < 1 || o.response > 1<<20 {
		return diagnostic(i.stderr, badInput, "active limits are outside the allowed range")
	}
	o.target, _ = os.LookupEnv("VINTAR_TARGET_ORIGIN")
	target, err := execution.ParseLoopbackOrigin(o.target)
	if err != nil {
		return diagnostic(i.stderr, badInput, "target origin must be exact IPv4 or IPv6 loopback")
	}
	policy, err := execution.LoadRuntimePolicy(os.LookupEnv)
	if err != nil {
		return diagnostic(i.stderr, badInput, "trusted runtime policy is invalid")
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return activeFailure(i, "cannot open the workspace")
	}
	defer root.Close()
	cases, err := casefile.LoadBatch(i.ctx, root, o.cases, int64(o.requests))
	if err != nil {
		return activeContextFailure(i, "cannot load the selected cases")
	}

	planned := make([]string, len(cases))
	approvals := make([]execution.ApprovalRequest, len(cases))
	requested := execution.PolicyLimits{MaxRequests: o.requests, Rate: o.rate, Timeout: seconds(o.timeout), MaxResponseSize: o.response, Deadline: policy.Limits().Deadline}
	remaining := int64(policy.Limits().MaxRequests)
	for n, c := range cases {
		if c.Version != casefile.Version2 || c.IdentityID == nil || c.Approval == nil {
			return diagnostic(i.stderr, badInput, "selected cases are not executable reviewed cases")
		}
		origin, e := execution.ParseTrustedOrigin(c.Request.AllowedOrigin)
		if e != nil || origin != target {
			return diagnostic(i.stderr, badInput, "selected cases do not bind to the target")
		}
		a := c.Approval
		ar := execution.ApprovalRequest{CaseID: c.ID, IdentityID: *c.IdentityID, Origin: target, Method: string(a.Method), Path: a.Path, Environment: a.EnvironmentClass}
		if a.PostJSON != nil {
			ar.OperationDigest = a.PostJSON.OperationDefinitionSHA256
			ar.BaselineDigest = a.PostJSON.BaselineBodySHA256
			ar.SideEffect = a.PostJSON.SideEffect
		}
		planned[n], approvals[n] = c.ID, ar
		requested.Rate = math.Min(requested.Rate, c.Limits.RequestsPerSecond)
		remaining -= c.Limits.MaxRequests
		if remaining < 0 {
			return diagnostic(i.stderr, badInput, "aggregate request limit exceeds trusted policy")
		}
	}
	if err := validateTimingEnvelope(cases, requested, policy.Limits(), seconds(o.timeDeadline)); err != nil {
		return diagnostic(i.stderr, badInput, "timing execution budget cannot complete the reviewed schedule")
	}
	// PrepareAll validates every case/policy tuple before its second pass is
	// permitted to resolve even the first credential.
	prepared, err := policy.PrepareAll(i.ctx, approvals, []execution.Origin{target}, time.Now(), os.LookupEnv)
	if err != nil {
		return activeContextFailure(i, "trusted policy does not authorize the selected cases")
	}
	governor, err := policy.Governor(requested)
	if err != nil {
		return activeFailure(i, "active limits cannot be applied")
	}

	records := make([]report.Record, 0, len(cases))
	for n, c := range cases {
		caseCtx := i.ctx
		cancel := func() {}
		if c.Check == casefile.CheckTime {
			caseCtx, cancel = context.WithTimeout(i.ctx, seconds(o.timeDeadline))
		}
		caseTimeout := min(requested.Timeout, seconds(c.Limits.TimeoutSeconds))
		result, runErr := executeReviewedCase(caseCtx, c, prepared[n], governor, caseTimeout)
		cancel()
		if runErr != nil || i.ctx.Err() != nil {
			return activeContextFailure(i, "case execution failed")
		}
		records = append(records, report.Record{CaseID: c.ID, Expected: decision.Verdict(c.ExpectedVerdict), Decision: result})
		if result.Facts.Operational != nil {
			break
		}
	}
	data, exit, err := report.MarshalBatch(planned, records, o.pretty)
	if err != nil {
		return activeFailure(i, "cannot construct the verification report")
	}
	return writeText(i.stdout, i.stderr, string(data), exit)
}

func invalidBound(v, low, high float64) bool {
	return math.IsNaN(v) || math.IsInf(v, 0) || v < low || v > high
}
func seconds(v float64) time.Duration                { return time.Duration(v * float64(time.Second)) }
func activeFailure(i invocation, message string) int { return diagnostic(i.stderr, operation, message) }
func activeContextFailure(i invocation, message string) int {
	if errors.Is(i.ctx.Err(), context.Canceled) {
		return diagnostic(i.stderr, interrupted, "command interrupted")
	}
	return activeFailure(i, message)
}

type activeSender func(context.Context, casefile.Case, execution.PreparedOperation, *execution.Governor, time.Duration, string, bool) (execution.HTTPResponse, bool, error)

func executeReviewedCase(ctx context.Context, c casefile.Case, op execution.PreparedOperation, governor *execution.Governor, timeout time.Duration) (decision.Result, error) {
	return executeReviewedCaseWithSender(ctx, c, op, governor, timeout, activeSend)
}

func executeReviewedCaseWithSender(ctx context.Context, c casefile.Case, op execution.PreparedOperation, governor *execution.Governor, timeout time.Duration, send activeSender) (decision.Result, error) {
	switch c.Check {
	case casefile.CheckBoolean:
		kinds := []string{"baseline", "true", "false", "baseline", "false", "true"}
		payloads := []string{"", c.Probes.Boolean.TruePayload, c.Probes.Boolean.FalsePayload, "", c.Probes.Boolean.FalsePayload, c.Probes.Boolean.TruePayload}
		obs := make([]decision.Observation, 0, 6)
		echoes := make([]echoInput, 0, 6)
		for n := range kinds {
			value, err := activeRequestValue(c, payloads[n], payloads[n] != "")
			if err != nil {
				return decision.Result{}, err
			}
			res, _, err := send(ctx, c, op, governor, timeout, payloads[n], payloads[n] != "")
			if err != nil {
				return decision.Result{}, err
			}
			sum := sha256.Sum256(res.Body)
			obs = append(obs, decision.Observation{Kind: kinds[n], StatusCode: res.Status, BodySize: int64(len(res.Body)), Elapsed: res.Elapsed.Seconds(), BodyDigest: hex.EncodeToString(sum[:]), Truncated: res.Truncated})
			echoes = append(echoes, echoInput{body: res.Body, value: value})
			if res.Status == 429 || res.Truncated || res.Status < 200 || res.Status > 299 {
				break
			}
		}
		input := decision.BooleanInput{Observations: obs, RequestCount: int64(len(obs))}
		if len(obs) == 6 {
			normalized := normalizeContextBoundEchoes(echoes)
			input.Normalized = make([]decision.Observation, len(obs))
			for n := range obs {
				input.Normalized[n] = obs[n]
				sum := sha256.Sum256(normalized[n].body)
				input.Normalized[n].BodySize = int64(len(normalized[n].body))
				input.Normalized[n].BodyDigest = hex.EncodeToString(sum[:])
				input.NormalizedEchoCount += int64(normalized[n].count)
			}
		}
		return decision.EvaluateBoolean(input)
	case casefile.CheckError:
		payloads := []string{"", c.Probes.Error.ErrorPayload, "", c.Probes.Error.ErrorPayload}
		obs := make([]decision.ErrorObservation, 0, 4)
		for n, payload := range payloads {
			res, _, err := send(ctx, c, op, governor, timeout, payload, n%2 == 1)
			if err != nil {
				return decision.Result{}, err
			}
			kind := "baseline"
			if n%2 == 1 {
				kind = "probe"
			}
			obs = append(obs, decision.ErrorObservation{Kind: kind, StatusCode: res.Status, Truncated: res.Truncated, Matches: knownErrorSignatures(res.Body)})
			if res.Status == 429 || res.Truncated {
				break
			}
		}
		return decision.EvaluateError(decision.ErrorInput{Observations: obs})
	case casefile.CheckTime:
		kinds := []string{"baseline", "control", "delay", "control", "delay", "baseline", "delay", "baseline", "control"}
		payloads := []string{"", c.Probes.Time.ControlPayload, c.Probes.Time.DelayPayload, c.Probes.Time.ControlPayload, c.Probes.Time.DelayPayload, "", c.Probes.Time.DelayPayload, "", c.Probes.Time.ControlPayload}
		elapsed := make([]float64, 0, 9)
		for n := range kinds {
			if err := ctx.Err(); err != nil {
				if errors.Is(err, context.Canceled) {
					return decision.Result{}, err
				}
				return decision.EvaluateTime(decision.TimeInput{RequestCount: int64(len(elapsed))})
			}
			res, started, err := send(ctx, c, op, governor, timeout, payloads[n], payloads[n] != "")
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					if !started {
						return decision.EvaluateTime(decision.TimeInput{RequestCount: int64(len(elapsed))})
					}
					condition := "timeout"
					if errors.Is(err, execution.ErrBatchDeadline) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
						condition = "deadline"
					}
					return decision.EvaluateTime(decision.TimeInput{RequestCount: int64(len(elapsed) + 1), Terminal: &decision.OperationalFacts{Stage: "time", Sequence: n + 1, Kind: kinds[n], Condition: condition}})
				}
				return decision.Result{}, err
			}
			elapsed = append(elapsed, res.Elapsed.Seconds())
			if condition := activeCondition(res); condition != "" {
				status := res.Status
				return decision.EvaluateTime(decision.TimeInput{RequestCount: int64(len(elapsed)), Terminal: &decision.OperationalFacts{Stage: "time", Sequence: n + 1, Kind: kinds[n], Condition: condition, StatusCode: &status}})
			}
		}
		return decision.EvaluateTime(decision.TimeInput{RequestCount: 9, Predicates: timingPredicates(elapsed, c.Probes.Time.ExpectedDelaySeconds)})
	}
	return decision.Result{}, errors.New("unsupported case")
}

func activeCondition(r execution.HTTPResponse) string {
	if r.Status == 429 {
		return "rate_limited"
	}
	if r.Truncated {
		return "truncated"
	}
	if r.Status < 200 || r.Status > 299 {
		return "non_success_status"
	}
	return ""
}

func activeSend(ctx context.Context, c casefile.Case, op execution.PreparedOperation, governor *execution.Governor, timeout time.Duration, payload string, replace bool) (res execution.HTTPResponse, started bool, err error) {
	var attemptErr error
	err = governor.Run(ctx, func(requestCtx context.Context, cap int64) (bool, error) {
		body, query, e := activeRequest(c, payload, replace)
		if e != nil {
			return true, e
		}
		headers := map[string]string{}
		if c.Request.Method == casefile.POST {
			headers["Content-Type"] = "application/json"
		}
		if e = op.ApplyCredential(headers); e != nil {
			return true, e
		}
		req := execution.HTTPRequest{Method: op.Method, URL: op.URL, Headers: headers, Body: body, RawQuery: query}
		started = true
		res, e = execution.SendHTTP(requestCtx, req, timeout, cap)
		attemptErr = e
		return e != nil || res.Status == 429 || res.Truncated, e
	})
	if errors.Is(attemptErr, context.DeadlineExceeded) &&
		!errors.Is(err, execution.ErrBatchDeadline) && !errors.Is(err, execution.ErrRequestTimeout) {
		err = attemptErr
	}
	return res, started, err
}

func activeRequest(c casefile.Case, payload string, replace bool) ([]byte, *string, error) {
	if c.Request.Method == casefile.GET {
		pairs := append([]casefile.QueryPair(nil), c.Request.Params...)
		if replace {
			q, seen := c.Injection.Query, int64(0)
			for n := range pairs {
				if pairs[n].Name == q.Name {
					if seen == q.Occurrence {
						if q.Mode == casefile.Append {
							pairs[n].Value += payload
						} else {
							pairs[n].Value = payload
						}
						break
					}
					seen++
				}
			}
		}
		query := casefile.EncodeQuery(pairs)
		return nil, &query, nil
	}
	if !replace {
		return append([]byte(nil), c.Request.JSONBody...), nil, nil
	}
	value, err := strictjson.Parse(c.Request.JSONBody)
	if err != nil || !replaceJSONPointer(&value, c.Injection.JSON.Pointer, payload) {
		return nil, nil, errors.New("invalid reviewed JSON replacement")
	}
	var body bytes.Buffer
	if err := strictjson.NewEncoder(&body, nil).Value(value); err != nil {
		return nil, nil, err
	}
	return body.Bytes(), nil, nil
}

func activeRequestValue(c casefile.Case, payload string, replace bool) (string, error) {
	if c.Request.Method == casefile.GET {
		q := c.Injection.Query
		if q == nil {
			return "", errors.New("missing reviewed query injection")
		}
		seen := int64(0)
		for _, pair := range c.Request.Params {
			if pair.Name != q.Name {
				continue
			}
			if seen == q.Occurrence {
				if !replace {
					return pair.Value, nil
				}
				if q.Mode == casefile.Append {
					return pair.Value + payload, nil
				}
				return payload, nil
			}
			seen++
		}
		return "", errors.New("reviewed query injection is absent")
	}
	if replace {
		return payload, nil
	}
	value, err := strictjson.Parse(c.Request.JSONBody)
	if err != nil {
		return "", err
	}
	selected, ok := jsonPointerString(value, c.Injection.JSON.Pointer)
	if !ok {
		return "", errors.New("reviewed JSON injection is absent")
	}
	return selected, nil
}

func jsonPointerString(root any, pointer string) (string, bool) {
	if pointer == "" {
		value, ok := root.(string)
		return value, ok
	}
	tokens := strings.Split(pointer[1:], "/")
	for n := range tokens {
		tokens[n] = strings.ReplaceAll(strings.ReplaceAll(tokens[n], "~1", "/"), "~0", "~")
	}
	value := root
	for _, token := range tokens {
		switch node := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = node[token]
			if !ok {
				return "", false
			}
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) || strconv.Itoa(index) != token {
				return "", false
			}
			value = node[index]
		default:
			return "", false
		}
	}
	selected, ok := value.(string)
	return selected, ok
}

func replaceJSONPointer(root *any, pointer, payload string) bool {
	if pointer == "" {
		*root = payload
		return true
	}
	tokens := strings.Split(pointer[1:], "/")
	for n := range tokens {
		tokens[n] = strings.ReplaceAll(strings.ReplaceAll(tokens[n], "~1", "/"), "~0", "~")
	}
	var walk func(*any, int) bool
	walk = func(node *any, at int) bool {
		if at == len(tokens) {
			if _, ok := (*node).(string); !ok {
				return false
			}
			*node = payload
			return true
		}
		switch x := (*node).(type) {
		case map[string]any:
			child, ok := x[tokens[at]]
			if !ok {
				return false
			}
			if !walk(&child, at+1) {
				return false
			}
			x[tokens[at]] = child
			return true
		case []any:
			idx, e := strconv.Atoi(tokens[at])
			if e != nil || idx < 0 || idx >= len(x) || strconv.Itoa(idx) != tokens[at] {
				return false
			}
			return walk(&x[idx], at+1)
		}
		return false
	}
	return walk(root, 0)
}

var reviewedErrorSignatures = []struct {
	pattern  *regexp.Regexp
	dbms, id string
}{
	{regexp.MustCompile(`(?i)(?:Microsoft (?:OLE DB Provider|ODBC SQL Server Driver)[^\r\n]{0,128}SQL Server[^\r\n]{0,128}(?:Incorrect syntax near|Unclosed quotation mark)|SQLServerException:[^\r\n]{0,128}(?:Incorrect syntax near|Unclosed quotation mark))`), "mssql", "mssql_syntax_error"},
	{regexp.MustCompile(`(?i)(?:SQLSTATE\[42000\][^\r\n]{0,96}(?:1064|SQL syntax)|You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version)`), "mysql", "mysql_syntax_error_1064"},
	{regexp.MustCompile(`(?i)(?:ORA-00917:\s{0,16}missing comma|ORA-00933:\s{0,16}SQL command not properly ended|ORA-01756:\s{0,16}quoted string not properly terminated)`), "oracle", "oracle_syntax_error"},
	{regexp.MustCompile(`(?i)(?:org\.postgresql\.util\.PSQLException|PG::SyntaxError):\s{0,16}ERROR:\s{0,16}syntax error at or near`), "postgresql", "postgresql_syntax_error"},
	{regexp.MustCompile(`(?i)(?:sqlite3\.)?OperationalError:\s{0,16}(?:near\s{1,8}[^\r\n]{0,128}\s{1,8}syntax error|unrecognized token:)`), "sqlite", "sqlite_operational_syntax"},
}

func knownErrorSignatures(body []byte) []decision.Signature {
	var out []decision.Signature
	for _, item := range reviewedErrorSignatures {
		if item.pattern.Match(body) {
			out = append(out, decision.Signature{DBMS: item.dbms, ID: item.id})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DBMS < out[j].DBMS })
	return out
}

func timingPredicates(samples []float64, delay float64) *decision.TimingPredicates {
	baseline := []float64{samples[0], samples[5], samples[7]}
	control := []float64{samples[1], samples[3], samples[8]}
	delayed := []float64{samples[2], samples[4], samples[6]}
	drift := math.Max(math.Abs(baseline[2]-baseline[0]), math.Abs(control[2]-control[0]))
	median := func(v []float64) float64 { sort.Float64s(v); return v[1] }
	span := func(v []float64) float64 { sort.Float64s(v); return v[2] - v[0] }
	b, c, d := median(baseline), median(control), median(delayed)
	stability := math.Max(.12, delay*.25)
	medianExcess := d - c
	minimumDelayMargin := delayed[0] - control[2]
	return &decision.TimingPredicates{
		BaselineSpanExceeded: span(baseline) > stability, ControlSpanExceeded: span(control) > stability,
		BaselineControlDifferenceExceeded: math.Abs(b-c) > stability, DriftExceeded: drift > stability,
		DelaySpanExceeded: span(delayed) > stability, CandidateMedianMet: medianExcess >= delay*.75,
		CandidateMarginMet: minimumDelayMargin >= delay*.5, NoDelayConditionMet: medianExcess <= delay*.25,
	}
}

func validateTimingEnvelope(cases []casefile.Case, requested, allowed execution.PolicyLimits, timingDeadline time.Duration) error {
	rate := math.Min(requested.Rate, allowed.Rate)
	deadline := min(timingDeadline, allowed.Deadline)
	for _, c := range cases {
		if c.Check != casefile.CheckTime {
			continue
		}
		timeout := min(requested.Timeout, seconds(c.Limits.TimeoutSeconds), allowed.Timeout)
		if timeout < seconds(c.Probes.Time.ExpectedDelaySeconds+.5) {
			return errors.New("effective request timeout is too short")
		}
		required := 9*timeout + time.Duration(8*float64(time.Second)/rate)
		if deadline < required {
			return errors.New("effective timing deadline is too short")
		}
	}
	return nil
}

package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/strictjson"
	"github.com/pelletier/go-toml/v2"
)

// MaterializedCase is inert Schema v1 TOML plus non-sensitive summary data.
// It conveys neither execution authority nor a prepared network operation.
type MaterializedCase struct {
	Content                []byte
	CaseID                 string
	ConfirmationConfigured bool
	MaxRequests            int64
}

type materialParameter struct {
	name, value string
}

type materialProbe struct {
	name  string
	value string
}

const schemaV1MaxCaseBytes = 65_536

// MaterializeCase rebuilds the reviewed decisions from the current offline
// inputs before rendering a case. It performs no file or network I/O.
func (d *Document) MaterializeCase(ctx context.Context, draft, answers, review, config []byte) (MaterializedCase, error) {
	if err := ctx.Err(); err != nil {
		return MaterializedCase{}, err
	}
	parsedReview, err := strictjson.Parse(review)
	reviewObject, ok := parsedReview.(map[string]any)
	if err != nil || !ok {
		return MaterializedCase{}, errors.New("Cannot read review report. Supply the bounded JSON output from review-draft.")
	}
	if reviewObject["schema_version"] != json.Number(strconv.Itoa(draftReviewSchemaVersion)) {
		return MaterializedCase{}, fmt.Errorf("Invalid review schema version. Supply the current version %d JSON output from review-draft.", draftReviewSchemaVersion)
	}
	inputID, ok := reviewObject["input_id"].(string)
	if !ok || inputID == "" {
		return MaterializedCase{}, errors.New("Invalid review report. Supply the current JSON output from review-draft.")
	}
	regenerated, err := d.ReviewDraft(ctx, draft, inputID, answers)
	if err != nil {
		return MaterializedCase{}, err
	}
	suppliedCanonical, suppliedErr := strictjson.Canonicalize(review)
	regeneratedCanonical, regeneratedErr := strictjson.Canonicalize(regenerated)
	if suppliedErr != nil || regeneratedErr != nil || !bytes.Equal(suppliedCanonical, regeneratedCanonical) {
		return MaterializedCase{}, errors.New("The review report no longer matches the current spec, draft, or answers. Rerun review-draft and supply its current --review output.")
	}

	operation, selected, err := d.validateBundle(ctx, draft, inputID)
	if err != nil {
		return MaterializedCase{}, err
	}
	answerValue, err := strictjson.Parse(answers)
	answerObject, _ := answerValue.(map[string]any)
	decisions, _ := answerObject["parameters"].(map[string]any)
	resolver := draftReviewCandidates{ctx: ctx, root: d.root, targets: make(map[string]referenceTarget), digests: make(map[string]string)}
	params := make([]materialParameter, 0, len(operation.Inputs))
	selectedOmitted := false
	for _, input := range operation.Inputs {
		if input.Location != "query" {
			continue
		}
		decision, value, err := resolver.decision(input, decisions[input.Name])
		if err != nil {
			return MaterializedCase{}, err
		}
		if decision.Status == "omitted" {
			selectedOmitted = selectedOmitted || input.ID == inputID
			continue
		}
		encoded, err := queryMaterialValue(value)
		if err != nil {
			return MaterializedCase{}, err
		}
		params = append(params, materialParameter{name: input.Name, value: encoded})
	}
	if selectedOmitted {
		return MaterializedCase{}, errors.New("The reviewed injection parameter was omitted. Supply a concrete value in --answers and rerun review-draft.")
	}
	return renderMaterializedCase(config, inputID, selected.Name, params, reviewObject["expected_verdict"])
}

const draftReviewSchemaVersion = 2

func queryMaterialValue(value any) (string, error) {
	switch value := value.(type) {
	case string:
		return value, nil
	case bool:
		return strconv.FormatBool(value), nil
	case json.Number:
		return value.String(), nil
	case float64:
		return reviewFloatLiteral(value)
	default:
		return "", errors.New("Reviewed query input is not a concrete scalar. Rerun review-draft with a scalar value.")
	}
}

func renderMaterializedCase(data []byte, inputID, selected string, params []materialParameter, expected any) (MaterializedCase, error) {
	if len(data) > 65_536 || !utf8.Valid(data) {
		return MaterializedCase{}, errors.New("Cannot read materialization config. Supply bounded UTF-8 TOML with the documented version 1 fields.")
	}
	var config map[string]any
	if err := toml.Unmarshal(data, &config); err != nil {
		return MaterializedCase{}, errors.New("Cannot read materialization config. Supply bounded UTF-8 TOML with the documented version 1 fields.")
	}
	if !exactKeys(config, "config_version", "input_id", "target", "injection", "probes", "limits") &&
		!exactKeys(config, "config_version", "type", "input_id", "target", "injection", "probes", "limits") {
		return MaterializedCase{}, errors.New("Invalid materialization config keys. Use only config_version, optional type, input_id, target, injection, probes, and limits.")
	}
	if config["config_version"] != int64(1) {
		return MaterializedCase{}, errors.New("Unsupported materialization config version. Set config_version = 1.")
	}
	if config["input_id"] != inputID {
		return MaterializedCase{}, errors.New("Config input ID does not match the reviewed draft. Copy input_id from the current review report.")
	}
	check := "sqli.boolean"
	if raw, present := config["type"]; present {
		var ok bool
		check, ok = raw.(string)
		if !ok || (check != "sqli.boolean" && check != "sqli.time" && check != "sqli.error") {
			return MaterializedCase{}, errors.New("Invalid materialization type. Use sqli.boolean, sqli.time, or sqli.error.")
		}
	}
	target, ok := exactTable(config["target"], "url", "allowed_origin")
	if !ok {
		return MaterializedCase{}, errors.New("Invalid target config. Supply only explicit url and allowed_origin fields.")
	}
	url, urlOK := nonemptyString(target["url"])
	origin, originOK := nonemptyString(target["allowed_origin"])
	if !urlOK || !originOK {
		return MaterializedCase{}, errors.New("Invalid target config. Supply nonempty url and allowed_origin fields.")
	}
	injection, ok := exactTable(config["injection"], "location", "name", "occurrence", "mode")
	if !ok || injection["location"] != "query" || injection["name"] != selected {
		return MaterializedCase{}, errors.New("Invalid injection config. Use the reviewed query input with location, name, occurrence, and mode.")
	}
	occurrence, occurrenceOK := injection["occurrence"].(int64)
	mode, modeOK := injection["mode"].(string)
	if !occurrenceOK || occurrence < 0 || !modeOK || (mode != "append" && mode != "replace") {
		return MaterializedCase{}, errors.New("Invalid injection occurrence or mode. Use a non-negative occurrence and append or replace.")
	}
	var matches int64
	for _, param := range params {
		if param.name == selected {
			matches++
		}
	}
	if occurrence >= matches {
		return MaterializedCase{}, errors.New("Injection occurrence does not identify a retained target parameter. Supply its zero-based occurrence.")
	}
	verdict, ok := expected.(string)
	if !ok || (verdict != "not_detected" && verdict != "inconclusive" && verdict != "vulnerable") {
		return MaterializedCase{}, errors.New("Review expected verdict is invalid. Rerun review-draft with an explicit expected verdict.")
	}

	probes, ok := config["probes"].(map[string]any)
	if !ok || probes["selection"] != "explicit" {
		return MaterializedCase{}, errors.New("Invalid probes config. Supply explicit reviewed payloads; materialization does not generate payloads.")
	}
	limits, ok := exactTable(config["limits"], "max_requests", "requests_per_second", "timeout_seconds")
	if !ok {
		return MaterializedCase{}, errors.New("Invalid limits config. Supply max_requests, requests_per_second, and timeout_seconds.")
	}
	maxRequests, maxOK := limits["max_requests"].(int64)
	rps, rpsOK := materialNumber(limits["requests_per_second"])
	timeout, timeoutOK := materialNumber(limits["timeout_seconds"])
	if !maxOK || !rpsOK || !timeoutOK || rps < 0.1 || rps > 10 || timeout < 0.1 || timeout > 60 {
		return MaterializedCase{}, errors.New("Invalid materialization limits. Use the documented finite request, rate, and timeout bounds.")
	}

	caseID := strings.Replace(inputID, "input-", "case-", 1)
	if check == "sqli.time" {
		caseID += "-time"
	} else if check == "sqli.error" {
		caseID += "-error"
	}
	if !strings.HasPrefix(inputID, "input-") || len(caseID) > 64 {
		return MaterializedCase{}, errors.New("Reviewed input cannot produce a valid Schema v1 case identifier.")
	}
	var probeValues []materialProbe
	var expectedDelay *float64
	confirmation := false
	switch check {
	case "sqli.boolean":
		if !exactKeys(probes, "selection", "true_payload", "false_payload") &&
			!exactKeys(probes, "selection", "true_payload", "false_payload", "confirmation") {
			return MaterializedCase{}, errors.New("Invalid Boolean probes config. Supply explicit true_payload and false_payload with an optional complete confirmation table.")
		}
		truePayload, trueOK := nonemptyString(probes["true_payload"])
		falsePayload, falseOK := nonemptyString(probes["false_payload"])
		values := []string{truePayload, falsePayload}
		probeValues = []materialProbe{{"true_payload", truePayload}, {"false_payload", falsePayload}}
		if raw, present := probes["confirmation"]; present {
			block, valid := exactTable(raw, "true_payload", "false_payload", "baseline_preserving_control")
			ct, ctOK := nonemptyString(block["true_payload"])
			cf, cfOK := nonemptyString(block["false_payload"])
			cc, ccOK := nonemptyString(block["baseline_preserving_control"])
			if !valid || !ctOK || !cfOK || !ccOK {
				return MaterializedCase{}, errors.New("Invalid explicit confirmation config. Supply all three reviewed payloads.")
			}
			values = append(values, ct, cf, cc)
			probeValues = append(probeValues, materialProbe{"true_payload", ct}, materialProbe{"false_payload", cf}, materialProbe{"baseline_preserving_control", cc})
			confirmation = true
		}
		if !trueOK || !falseOK || !distinctStrings(values) {
			return MaterializedCase{}, errors.New("Invalid Boolean payloads. Supply distinct nonempty reviewed values.")
		}
		want := int64(6)
		if confirmation {
			want = 18
		}
		if maxRequests != want {
			return MaterializedCase{}, fmt.Errorf("Invalid request limit. Set max_requests = %d for this Boolean case.", want)
		}
	case "sqli.time":
		if !exactKeys(probes, "selection", "delay_payload", "control_payload", "expected_delay_seconds") {
			return MaterializedCase{}, errors.New("Invalid time probes config. Supply explicit delay_payload, control_payload, and expected_delay_seconds.")
		}
		delay, delayOK := nonemptyString(probes["delay_payload"])
		control, controlOK := nonemptyString(probes["control_payload"])
		delaySeconds, delayNumberOK := materialNumber(probes["expected_delay_seconds"])
		if !delayOK || !controlOK || delay == control || !delayNumberOK || delaySeconds < 0.25 || delaySeconds > 2 || maxRequests != 9 || timeout < delaySeconds+0.5 || timeout > 8 {
			return MaterializedCase{}, errors.New("Invalid time probes or limits. Use distinct explicit payloads, delay 0.25 through 2.0, nine requests, and a compatible timeout.")
		}
		probeValues = []materialProbe{{"delay_payload", delay}, {"control_payload", control}}
		expectedDelay = &delaySeconds
	case "sqli.error":
		if !exactKeys(probes, "selection", "error_payload") || maxRequests != 4 {
			return MaterializedCase{}, errors.New("Invalid Error probes or limits. Supply one explicit error_payload and max_requests = 4.")
		}
		payload, payloadOK := nonemptyString(probes["error_payload"])
		if !payloadOK {
			return MaterializedCase{}, errors.New("Invalid Error payload. Supply one nonempty reviewed value.")
		}
		probeValues = []materialProbe{{"error_payload", payload}}
	}

	var out boundedCaseBuilder
	out.WriteString("version = 1\nid = ")
	out.WriteTOMLString(caseID)
	out.WriteString("\ntype = ")
	out.WriteTOMLString(check)
	out.WriteString("\nexpected_verdict = ")
	out.WriteTOMLString(verdict)
	out.WriteString("\n\n[target]\nurl = ")
	out.WriteTOMLString(url)
	out.WriteString("\nallowed_origin = ")
	out.WriteTOMLString(origin)
	out.appendByte('\n')
	if len(params) == 0 {
		out.WriteString("params = []\n")
	}
	for _, param := range params {
		out.WriteString("\n[[target.params]]\nname = ")
		out.WriteTOMLString(param.name)
		out.WriteString("\nvalue = ")
		out.WriteTOMLString(param.value)
		out.appendByte('\n')
	}
	out.WriteString("\n[injection]\nlocation = \"query\"\nname = ")
	out.WriteTOMLString(selected)
	fmt.Fprintf(&out, "\noccurrence = %d\nmode = ", occurrence)
	out.WriteTOMLString(mode)
	out.WriteString("\n\n[probes]\n")
	for i, probe := range probeValues {
		if confirmation && i == 2 {
			out.WriteString("\n[probes.confirmation]\n")
		}
		out.WriteString(probe.name)
		out.WriteString(" = ")
		out.WriteTOMLString(probe.value)
		if i+1 < len(probeValues) {
			out.appendByte('\n')
		}
	}
	if expectedDelay != nil {
		out.WriteString("\nexpected_delay_seconds = ")
		out.WriteString(materialNumberLiteral(*expectedDelay))
	}
	fmt.Fprintf(&out, "\n\n[limits]\nmax_requests = %d\nrequests_per_second = %s\ntimeout_seconds = %s\n",
		maxRequests, materialNumberLiteral(limits["requests_per_second"]), materialNumberLiteral(limits["timeout_seconds"]))
	if out.overflow {
		return MaterializedCase{}, errors.New("Generated case exceeds the Schema v1 size limit. Shorten the reviewed values or materialization config.")
	}
	return MaterializedCase{Content: []byte(out.String()), CaseID: caseID, ConfirmationConfigured: confirmation, MaxRequests: maxRequests}, nil
}

type boundedCaseBuilder struct {
	b        strings.Builder
	overflow bool
}

func (b *boundedCaseBuilder) Write(p []byte) (int, error) {
	want := len(p)
	remaining := schemaV1MaxCaseBytes - b.b.Len()
	if remaining < want {
		b.overflow = true
		if remaining <= 0 {
			return want, nil
		}
		p = p[:remaining]
	}
	_, _ = b.b.Write(p)
	return want, nil
}

func (b *boundedCaseBuilder) WriteString(value string) {
	remaining := schemaV1MaxCaseBytes - b.b.Len()
	if remaining < len(value) {
		b.overflow = true
		if remaining <= 0 {
			return
		}
		value = value[:remaining]
	}
	b.b.WriteString(value)
}

func (b *boundedCaseBuilder) appendByte(value byte) {
	if b.b.Len() >= schemaV1MaxCaseBytes {
		b.overflow = true
		return
	}
	b.b.WriteByte(value)
}

func (b *boundedCaseBuilder) WriteRune(value rune) {
	var encoded [utf8.UTFMax]byte
	count := utf8.EncodeRune(encoded[:], value)
	_, _ = b.Write(encoded[:count])
}

func (b *boundedCaseBuilder) WriteTOMLString(value string) {
	b.appendByte('"')
	for _, r := range value {
		if b.overflow {
			return
		}
		switch r {
		case '"', '\\':
			b.appendByte('\\')
			b.WriteRune(r)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				_, _ = fmt.Fprintf(b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.appendByte('"')
}

func (b *boundedCaseBuilder) String() string { return b.b.String() }

func exactTable(raw any, keys ...string) (map[string]any, bool) {
	table, ok := raw.(map[string]any)
	return table, ok && exactKeys(table, keys...)
}

func exactKeys(table map[string]any, keys ...string) bool {
	if len(table) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := table[key]; !ok {
			return false
		}
	}
	return true
}

func nonemptyString(raw any) (string, bool) {
	value, ok := raw.(string)
	return value, ok && value != "" && utf8.ValidString(value)
}

// The validated numbers have small, positive bounds. Preserve the released
// writer's distinction between TOML integers and floats for bytewise reuse.
func materialNumberLiteral(raw any) string {
	if integer, ok := raw.(int64); ok {
		return strconv.FormatInt(integer, 10)
	}
	literal := strconv.FormatFloat(raw.(float64), 'f', -1, 64)
	if !strings.Contains(literal, ".") {
		literal += ".0"
	}
	return literal
}

func materialNumber(raw any) (float64, bool) {
	var value float64
	switch raw := raw.(type) {
	case int64:
		value = float64(raw)
	case float64:
		value = raw
	default:
		return 0, false
	}
	return value, !math.IsNaN(value) && !math.IsInf(value, 0)
}

func distinctStrings(values []string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			return false
		}
		if _, ok := seen[value]; ok {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

package discovery

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestQueryMaterialValueUsesReviewFloatCanonicalForm(t *testing.T) {
	for _, tc := range []struct {
		value float64
		want  string
	}{
		{1.0, "1.0"},
		{math.Copysign(0, -1), "-0.0"},
	} {
		got, err := queryMaterialValue(tc.value)
		if err != nil || got != tc.want {
			t.Fatalf("queryMaterialValue(%v) = %q, %v; want %q", tc.value, got, err, tc.want)
		}
		if digest, err := reviewScalarDigest(tc.value); err != nil || digest == "" {
			t.Fatalf("review digest rejected canonical float: %q, %v", digest, err)
		}
	}
}

func TestRenderMaterializedCaseRejectsAggregateOverSchemaLimit(t *testing.T) {
	const inputID = "input-24a9c3cf0c3d01709121ac0d09079903"
	config := []byte(`config_version = 1
input_id = "` + inputID + `"
[target]
url = "https://example.invalid/a"
allowed_origin = "https://example.invalid"
[injection]
location = "query"
name = "q"
occurrence = 0
mode = "append"
[probes]
selection = "explicit"
true_payload = "reviewed-true"
false_payload = "reviewed-false"
[limits]
max_requests = 6
requests_per_second = 2.0
timeout_seconds = 5.0
`)
	secret := strings.Repeat("reviewed-private-value", 300)
	params := make([]materialParameter, 24)
	for i := range params {
		params[i] = materialParameter{name: "q", value: secret}
	}
	result, err := renderMaterializedCase(config, inputID, "q", params, "not_detected")
	if err == nil || result.Content != nil || strings.Contains(err.Error(), secret[:32]) {
		t.Fatalf("oversized aggregate was not rejected safely: bytes=%d err=%v", len(result.Content), err)
	}
	if schemaV1MaxCaseBytes != 65_536 {
		t.Fatalf("test assumption changed: schemaV1MaxCaseBytes=%d", schemaV1MaxCaseBytes)
	}
}

func TestRenderMaterializedCaseRejectsEscapedProbeOverSchemaLimit(t *testing.T) {
	const inputID = "input-24a9c3cf0c3d01709121ac0d09079903"
	payload := strings.Repeat(`\`, 33_000)
	config := []byte(`config_version = 1
input_id = "` + inputID + `"
[target]
url = "https://example.invalid/a"
allowed_origin = "https://example.invalid"
[injection]
location = "query"
name = "q"
occurrence = 0
mode = "append"
[probes]
selection = "explicit"
true_payload = '` + payload + `'
false_payload = "reviewed-false"
[limits]
max_requests = 6
requests_per_second = 2.0
timeout_seconds = 5.0
`)
	if len(config) > schemaV1MaxCaseBytes {
		t.Fatalf("test config exceeds input bound: %d", len(config))
	}
	result, err := renderMaterializedCase(config, inputID, "q", []materialParameter{{"q", "baseline"}}, "not_detected")
	if err == nil || result.Content != nil || strings.Contains(err.Error(), payload[:32]) {
		t.Fatalf("escaped oversized probe was not rejected safely: bytes=%d err=%v", len(result.Content), err)
	}
}

func TestMaterializeCaseRevalidatesReviewAndPreservesParameterOrder(t *testing.T) {
	const spec = `{"openapi":"3.1.0","paths":{"/items":{"get":{"parameters":[{"name":"z","in":"query","schema":{"type":"string"}},{"name":"q","in":"query","schema":{"type":"string"}},{"name":"a","in":"query","schema":{"type":"integer"}}]}}}}`
	doc, err := ParseDocument(t.Context(), []byte(spec), "openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := doc.Inventory(t.Context())
	if err != nil || len(inv.Operations) != 1 || len(inv.Operations[0].Inputs) != 3 {
		t.Fatalf("inventory: %+v, %v", inv, err)
	}
	id := inv.Operations[0].Inputs[1].ID
	if err := inv.Select([]string{id}); err != nil {
		t.Fatal(err)
	}
	draft, err := MarshalArtifact(inv.DraftBundle())
	if err != nil {
		t.Fatal(err)
	}
	answers := []byte(`{"version":1,"expected_verdict":"not_detected","parameters":{"z":{"value":"last"},"q":{"value":"baseline"},"a":{"value":7}}}`)
	review, err := doc.ReviewDraft(t.Context(), draft, id, answers)
	if err != nil {
		t.Fatal(err)
	}
	config := []byte(`config_version = 1
input_id = "` + id + `"

[target]
url = "https://example.invalid/items"
allowed_origin = "https://example.invalid"

[injection]
location = "query"
name = "q"
occurrence = 0
mode = "append"

[probes]
selection = "explicit"
true_payload = "reviewed-true"
false_payload = "reviewed-false"

[limits]
max_requests = 6
requests_per_second = 2.0
timeout_seconds = 5.0
`)
	result, err := doc.MaterializeCase(t.Context(), draft, answers, review, config)
	if err != nil {
		t.Fatal(err)
	}
	if result.CaseID != strings.Replace(id, "input-", "case-", 1) || result.MaxRequests != 6 {
		t.Fatalf("unexpected summary: %+v", result)
	}
	a := bytes.Index(result.Content, []byte(`name = "a"`))
	q := bytes.Index(result.Content, []byte(`name = "q"`))
	z := bytes.Index(result.Content, []byte(`name = "z"`))
	if a < 0 || q <= a || z <= q || bytes.Contains(result.Content, []byte("selection")) {
		t.Fatalf("parameter order or inert output changed: %s", result.Content)
	}
	if !bytes.HasSuffix(result.Content, []byte("requests_per_second = 2.0\ntimeout_seconds = 5.0\n")) {
		t.Fatalf("case lost the v0.6.0 decimal spelling of the limits: %s", result.Content)
	}
}

func TestMaterializeCaseFailsClosedOnReviewAndVersionMismatch(t *testing.T) {
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"private-baseline"}}}`
	doc, draft := testDraft(t, reviewFixture(t, "fixtures/discovery/openapi30.json"), "openapi.json")
	review, err := doc.ReviewDraft(t.Context(), draft, goldenDraftInput, []byte(answers))
	if err != nil {
		t.Fatal(err)
	}
	config := []byte(`config_version = 1
input_id = "` + goldenDraftInput + `"
[target]
url = "https://example.invalid/a"
allowed_origin = "https://example.invalid"
[injection]
location = "query"
name = "q"
occurrence = 0
mode = "append"
[probes]
selection = "explicit"
true_payload = "reviewed-true"
false_payload = "reviewed-false"
[limits]
max_requests = 6
requests_per_second = 2.0
timeout_seconds = 5.0
`)
	for _, tc := range []struct {
		name   string
		review []byte
	}{
		{"malformed", []byte(`{"schema_version":2`)},
		{"old version", bytes.Replace(review, []byte(`"schema_version":2`), []byte(`"schema_version":1`), 1)},
		{"inconsistent", bytes.Replace(review, []byte(`"expected_verdict":"not_detected"`), []byte(`"expected_verdict":"vulnerable"`), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := doc.MaterializeCase(t.Context(), draft, []byte(answers), tc.review, config)
			if err == nil || result.Content != nil || strings.Contains(err.Error(), "private-baseline") {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestRenderMaterializedCasePreservesDuplicateParameters(t *testing.T) {
	config := []byte(`config_version = 1
input_id = "input-24a9c3cf0c3d01709121ac0d09079903"
[target]
url = "https://example.invalid/a"
allowed_origin = "https://example.invalid"
[injection]
location = "query"
name = "q"
occurrence = 1
mode = "append"
[probes]
selection = "explicit"
true_payload = "reviewed-true"
false_payload = "reviewed-false"
[limits]
max_requests = 6
requests_per_second = 2.0
timeout_seconds = 5.0
`)
	params := []materialParameter{{"q", "first"}, {"x", "middle"}, {"q", "second"}}
	result, err := renderMaterializedCase(config, "input-24a9c3cf0c3d01709121ac0d09079903", "q", params, "not_detected")
	if err != nil {
		t.Fatal(err)
	}
	first := bytes.Index(result.Content, []byte(`value = "first"`))
	middle := bytes.Index(result.Content, []byte(`value = "middle"`))
	second := bytes.Index(result.Content, []byte(`value = "second"`))
	if first < 0 || middle <= first || second <= middle || !bytes.Contains(result.Content, []byte("occurrence = 1")) {
		t.Fatalf("duplicate parameters were reordered or collapsed: %s", result.Content)
	}
}

func TestRenderMaterializedCaseUsesVersionedCheckSuffixes(t *testing.T) {
	const inputID = "input-24a9c3cf0c3d01709121ac0d09079903"
	base := `config_version = 1
type = %q
input_id = "` + inputID + `"
[target]
url = "https://example.invalid/a"
allowed_origin = "https://example.invalid"
[injection]
location = "query"
name = "q"
occurrence = 0
mode = "append"
[probes]
selection = "explicit"
%s
[limits]
max_requests = %d
requests_per_second = 2.0
timeout_seconds = %s
`
	for _, tc := range []struct {
		check, probes, timeout, suffix string
		requests                       int
	}{
		{"sqli.time", "delay_payload = \"reviewed-delay\"\ncontrol_payload = \"reviewed-control\"\nexpected_delay_seconds = 0.5", "2.0", "-time", 9},
		{"sqli.error", "error_payload = \"reviewed-error\"", "5.0", "-error", 4},
	} {
		t.Run(tc.check, func(t *testing.T) {
			config := []byte(fmt.Sprintf(base, tc.check, tc.probes, tc.requests, tc.timeout))
			result, err := renderMaterializedCase(config, inputID, "q", []materialParameter{{"q", "baseline"}}, "not_detected")
			if err != nil || !strings.HasSuffix(result.CaseID, tc.suffix) || result.MaxRequests != int64(tc.requests) {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

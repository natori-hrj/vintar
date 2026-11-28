package discovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

const goldenDraftInput = "input-24a9c3cf0c3d01709121ac0d09079903"

func reviewFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../tests/" + path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func testDraft(t *testing.T, spec []byte, source string) (*Document, []byte) {
	t.Helper()
	d, err := ParseDocument(t.Context(), spec, source)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := d.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := inv.Select([]string{goldenDraftInput}); err != nil {
		t.Fatal(err)
	}
	bundle, err := MarshalArtifact(inv.DraftBundle())
	if err != nil {
		t.Fatal(err)
	}
	return d, bundle
}

func TestReviewDraftRecordsInputProvenance(t *testing.T) {
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"fixture-baseline"}}}`
	spec := reviewFixture(t, "fixtures/discovery/openapi30.json")
	doc, bundle := testDraft(t, spec, "openapi.json")
	report, err := doc.ReviewDraft(t.Context(), bundle, goldenDraftInput, []byte(answers))
	var result draftReviewReport
	if err != nil || json.Unmarshal(report, &result) != nil || result.InputID != goldenDraftInput ||
		result.SchemaVersion != 2 || result.Generator != GeneratorVersion ||
		result.SpecSHA256 != digestBytes(spec) || result.BundleSHA256 != digestBytes(bundle) ||
		bytes.Contains(report, []byte("fixture-baseline")) {
		t.Fatalf("unexpected review report: %q, %v", report, err)
	}
}

func TestBuildDraftReviewRejectsInvalidInputsWithoutEcho(t *testing.T) {
	const prefix = `{"version":1,"expected_verdict":"not_detected","parameters":`
	spec := reviewFixture(t, "fixtures/discovery/openapi30.json")
	doc, draft := testDraft(t, spec, "openapi.json")
	for _, tc := range []struct {
		name    string
		draft   []byte
		answers string
		reason  string
	}{
		{"old draft", []byte(`draft_version = 1`), "", "draft bundle is stale"},
		{"stale draft source", bytes.Replace(draft, []byte("openapi.json"), []byte("private_marker.json"), 1), "", "draft bundle is stale"},
		{"stale input", bytes.ReplaceAll(draft, []byte(goldenDraftInput), []byte("private_marker")), "", "draft bundle is stale"},
		{"edited draft", bytes.Replace(draft, []byte(`"method":"GET"`), []byte(`"method":"private_marker"`), 1), "", "draft bundle is stale"},
		{"edited declared field", bytes.Replace(draft, []byte(`"required":false`), []byte(`"required":true`), 1), "", "draft bundle is stale"},
		{"duplicate key in bundle", bytes.Replace(draft, []byte(`"schema_version":2`), []byte(`"schema_version":2,"schema_version":2`), 1), "", "draft bundle is stale"},
		{"duplicate JSON", draft, `{"private_marker":1,"private_marker":2}`, "unique keys"},
		{"float answer version", draft, `{"version":1.0,"expected_verdict":"not_detected","parameters":{}}`, "Set version to 1"},
		{"bad verdict", draft, `{"version":1,"expected_verdict":"private_marker","parameters":{}}`, "Explicitly set expected_verdict"},
		{"unknown query", draft, prefix + `{"private_marker":{"omit":true}}}`, "Use only declared query names"},
		{"missing decision", draft, prefix + `{}}`, "missing or invalid baseline decision"},
		{"null baseline", draft, prefix + `{"q":{"value":null}}}`, "require concrete non-null values"},
		{"non-scalar baseline", draft, prefix + `{"q":{"value":["private_marker"]}}}`, "Supply a concrete scalar value"},
		{"extra decision key", draft, prefix + `{"q":{"value":"private_marker","value_sha256":"private_marker"}}}`, "invalid decision keys"},
		{"invalid omit", draft, prefix + `{"q":{"omit":false}}}`, "invalid decision keys"},
		{"arbitrary pointer", draft, prefix + `{"q":{"pointer":"/private_marker"}}}`, "not a supported explicit local baseline candidate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := doc.ReviewDraft(t.Context(), tc.draft, goldenDraftInput, []byte(tc.answers))
			if report != nil || err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.reason)) || strings.Contains(err.Error(), "private_marker") {
				t.Fatalf("report = %q, err = %v", report, err)
			}
		})
	}
}

func TestBuildDraftReviewLocalCandidateProvenance(t *testing.T) {
	const parameter = "/components/parameters/q"
	const schema = "/components/schemas/Q"
	const literal = `"\u00e9\u007f\ud83d\ude00<&"`
	const source = "archive/<é😀>.json"
	const spec = `{
		"openapi":"3.1.2",
		"paths":{"/a":{"get":{"parameters":[
			{"$ref":"#/components/parameters/q"},
			{"name":"aux", "in":"query","schema":{"type":"string"}}
		]}}},
		"components":{
			"parameters":{"q":{"name":"q","in":"query","required":true,
				"example":"é\u007f😀<&",
				"examples":{
					"a/~%":{"value":"é\u007f😀<&"},
					"alias":{"$ref":"#%2Fcomponents%2Fexamples%2FAlias"},
					"external":{"$ref":"https://private_marker.invalid/examples.json"},
					"cyclic":{"$ref":"#/components/examples/Cycle"},
					"missing":{"$ref":"#/components/examples/private_marker"},
					"externalValue":{"externalValue":"private_marker","value":"private_marker"}
				},
				"schema":{"$ref":"#/components/schemas/Q"}
			}},
			"examples":{
				"Alias":{"$ref":"#/components/examples/E"},
				"E":{"value":"é\u007f😀<&"},
				"Cycle":{"$ref":"#/components/examples/Cycle"}
			},
			"schemas":{"Q":{"type":"string","example":"é\u007f😀<&", "examples":["é\u007f😀<&"],"default":"é\u007f😀<&","enum":["é\u007f😀<&"]}}
		}
	}`
	doc, draft := testDraft(t, []byte(spec), source)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(literal)))
	for _, tc := range []struct {
		pointer, canonical, reason string
	}{
		{parameter + "/example", parameter + "/example", ""},
		{parameter + "/examples/a~1~0%/value", parameter + "/examples/a~1~0%/value", ""},
		{parameter + "/examples/alias", "/components/examples/E/value", ""},
		{parameter + "/examples/alias/value", "/components/examples/E/value", ""},
		{"/components/examples/E/value", "/components/examples/E/value", ""},
		{schema + "/example", schema + "/example", ""},
		{schema + "/examples/0", schema + "/examples/0", ""},
		{schema + "/default", schema + "/default", ""},
		{schema + "/enum/0", schema + "/enum/0", ""},
		{schema + "/examples/00", "", "not a supported explicit local baseline candidate"},
		{parameter + "/schema/default", "", "not a supported explicit local baseline candidate"},
		{parameter + "/examples/external", "", "Bundle the spec"},
		{parameter + "/examples/cyclic/value", "", "Break the recursive reference chain"},
		{parameter + "/examples/missing/value", "", "Point to an existing declaration"},
		{parameter + "/examples/externalValue/value", "", "not a supported explicit local baseline candidate"},
	} {
		t.Run(tc.pointer, func(t *testing.T) {
			answers := fmt.Sprintf(`{"version":1,"expected_verdict":"inconclusive","parameters":{"q":{"pointer":%q,"value_sha256":%q},"aux":{"omit":true}}}`, tc.pointer, digest)
			report, err := doc.ReviewDraft(t.Context(), draft, goldenDraftInput, []byte(answers))
			if tc.reason != "" {
				if report != nil || err == nil || !strings.Contains(err.Error(), tc.reason) || strings.Contains(err.Error(), "private_marker") {
					t.Fatalf("report = %q, err = %v", report, err)
				}
				return
			}
			var result draftReviewReport
			if err != nil || json.Unmarshal(report, &result) != nil ||
				result.InputID != goldenDraftInput || result.Source.File != source ||
				result.Parameters["q"].Digest != digest || result.Parameters["aux"].Status != "omitted" {
				t.Fatalf("report = %q, err = %v", report, err)
			}
			provenance, ok := result.Parameters["q"].Source.(map[string]any)
			if !ok || provenance["file"] != source || provenance["pointer"] != tc.canonical {
				t.Fatalf("unexpected local provenance: %v", provenance)
			}
		})
	}
	for _, tc := range []struct{ name, decision, reason string }{
		{"required omit", `{"omit":true}`, "cannot be omitted"},
		{"stale value", `{"pointer":"` + schema + `/default","value_sha256":"private_marker"}`, "Stale baseline digest"},
		{"wrong digest type", `{"pointer":"` + schema + `/default","value_sha256":{}}`, "Stale baseline digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := `{"version":1,"expected_verdict":"vulnerable","parameters":{"q":` + tc.decision + `,"aux":{"omit":true}}}`
			report, err := doc.ReviewDraft(t.Context(), draft, goldenDraftInput, []byte(answers))
			if report != nil || err == nil || !strings.Contains(err.Error(), tc.reason) || strings.Contains(err.Error(), "private_marker") {
				t.Fatalf("report = %q, err = %v", report, err)
			}
		})
	}
}

func TestBuildDraftReviewCanonicalScalarDigests(t *testing.T) {
	spec := reviewFixture(t, "fixtures/discovery/openapi30.json")
	doc, draft := testDraft(t, spec, "openapi.json")
	for _, tc := range []struct{ input, canonical string }{
		{`-0`, `0`},
		{`-0.0`, `-0.0`},
		{`1e0`, `1.0`},
		{`1e-5`, `1e-05`},
		{`100000000000000000000000000000000001`, `100000000000000000000000000000000001`},
		{`"\ud83d\ude00"`, `"\ud83d\ude00"`},
		{`true`, `true`},
	} {
		t.Run(tc.input, func(t *testing.T) {
			answers := `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":` + tc.input + `}}}`
			report, err := doc.ReviewDraft(t.Context(), draft, goldenDraftInput, []byte(answers))
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(tc.canonical)))
			if err != nil || !bytes.Contains(report, []byte(`"value_sha256":"`+digest+`"`)) {
				t.Fatalf("report = %q, want digest %s, err = %v", report, digest, err)
			}
		})
	}
}

func TestBuildDraftReviewRejectsLoneSurrogateAnswer(t *testing.T) {
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"\ud800"}}}`
	spec := reviewFixture(t, "fixtures/discovery/openapi30.json")
	doc, bundle := testDraft(t, spec, "openapi.json")
	report, err := doc.ReviewDraft(t.Context(), bundle, goldenDraftInput, []byte(answers))
	if report != nil || err == nil || !strings.Contains(err.Error(), "Cannot read review answers") {
		t.Fatalf("non-scalar JSON answer produced review metadata: %q, %v", report, err)
	}
}

func TestBuildDraftReviewReferenceLimits(t *testing.T) {
	const aliasSelection = "/components/parameters/q/examples/first/value"
	for _, tc := range []struct {
		name, selection string
		chains, hops    int
		wantLimit       bool
	}{
		{"hop budget fits", aliasSelection, 1, 24, false},
		{"hop budget exceeded", aliasSelection, 1, 25, true},
		{"work budget exceeded", "/components/examples/not-a-candidate/value", 175, 24, true},
		{"selected alias before other work", aliasSelection, 175, 24, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			references := map[string]any{"first": map[string]string{"$ref": "#/components/examples/E1"}}
			examples := map[string]any{"E" + fmt.Sprint(tc.hops): map[string]string{"value": "fixture"}}
			for i := 1; i < tc.hops; i++ {
				examples["E"+fmt.Sprint(i)] = map[string]string{"$ref": fmt.Sprintf("#/components/examples/E%d", i+1)}
			}
			for i := 1; i < tc.chains; i++ {
				references[fmt.Sprintf("alias%d", i)] = map[string]string{"$ref": "#/components/examples/E1"}
			}
			refs, err := json.Marshal(references)
			if err != nil {
				t.Fatal(err)
			}
			targets, err := json.Marshal(examples)
			if err != nil {
				t.Fatal(err)
			}
			spec := fmt.Sprintf(`{"openapi":"3.1.0","paths":{"/a":{"get":{"parameters":[{"$ref":"#/components/parameters/q"}]}}},
				"components":{"parameters":{"q":{"name":"q","in":"query","schema":{"type":"string"},"examples":%s}},"examples":%s}}`, refs, targets)
			answers := fmt.Sprintf(`{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"pointer":%q}}}`, tc.selection)
			doc, bundle := testDraft(t, []byte(spec), "openapi.json")
			report, err := doc.ReviewDraft(t.Context(), bundle, goldenDraftInput, []byte(answers))
			if tc.wantLimit {
				if report != nil || err != errReviewRefLimit {
					t.Fatalf("report = %q, err = %v", report, err)
				}
			} else if err != nil || !strings.Contains(string(report), fmt.Sprintf(`"pointer":"/components/examples/E%d/value"`, tc.hops)) {
				t.Fatalf("report = %q, err = %v", report, err)
			}
		})
	}
}

func TestReviewDraftIgnoresJSONWhitespaceButBindsExactBytes(t *testing.T) {
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"omit":true}}}`
	spec := reviewFixture(t, "fixtures/discovery/openapi30.json")
	doc, bundle := testDraft(t, spec, "one\u2028two\u2029three.json")
	bundle = append(bundle, '\n')
	report, err := doc.ReviewDraft(t.Context(), bundle, goldenDraftInput, []byte(answers))
	if err != nil || !bytes.Contains(report, []byte(digestBytes(bundle))) {
		t.Fatalf("report = %q, err = %v", report, err)
	}
}

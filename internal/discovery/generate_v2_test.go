package discovery

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/sqliprofile"
	"github.com/natori-hrj/vintar/internal/strictjson"
)

func TestRenderV2CaseSetMatchesAcceptanceGoldenBytes(t *testing.T) {
	base := filepath.Join("..", "..", "tests", "golden", "generation", "get-query")
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(base, name))
		if err != nil {
			t.Fatalf("read golden %s: %v", name, err)
		}
		return data
	}

	spec := read("openapi.json")
	draft := read("draft-v2.json")
	answers := read("answers-v1.json")
	review := read("review-v2.json")
	wantManifest := read("manifest-v1.json")

	doc, err := ParseDocument(t.Context(), spec, "openapi.json")
	if err != nil {
		t.Fatalf("ParseDocument: %v", err)
	}
	inputID := "input-69993aca1ad6d5b598f82a033468958d"
	regenerated, err := doc.ReviewDraft(t.Context(), draft, inputID, answers)
	if err != nil {
		t.Fatalf("ReviewDraft: %v", err)
	}
	wantReview, err := strictjson.Canonicalize(review)
	if err != nil {
		t.Fatalf("Canonicalize(golden review): %v", err)
	}
	gotReview, err := strictjson.Canonicalize(regenerated)
	if err != nil {
		t.Fatalf("Canonicalize(regenerated review): %v", err)
	}
	if !bytes.Equal(gotReview, wantReview) {
		t.Fatal("golden review fixture did not match regenerated canonical JSON")
	}
	reformattedReview, err := strictjson.Canonicalize(append(bytes.Clone(review), '\n'))
	if err != nil || !bytes.Equal(gotReview, reformattedReview) {
		t.Fatalf("reformatted golden review did not remain canonically equal: %v", err)
	}

	// Use the exact acceptance vector expansions fixed by PR #117 to confirm
	// renderV2CaseSet produces byte-for-byte identical case TOML and manifest.
	expansions := []sqliprofile.Expansion{
		{
			Check: sqliprofile.CheckBoolean,
			Probes: sqliprofile.Probes{
				Boolean: &sqliprofile.BooleanProbes{
					TruePayload:  "boolean-true-v1",
					FalsePayload: "boolean-false-v1",
				},
			},
			Limits: sqliprofile.Limits{MaxRequests: 6, RequestsPerSecond: 2.0, TimeoutSeconds: 5.0},
		},
		{
			Check: sqliprofile.CheckError,
			Probes: sqliprofile.Probes{
				Error: &sqliprofile.ErrorProbes{ErrorPayload: "error-probe-v1"},
			},
			Limits: sqliprofile.Limits{MaxRequests: 4, RequestsPerSecond: 2.0, TimeoutSeconds: 5.0},
		},
		{
			Check: sqliprofile.CheckTime,
			Probes: sqliprofile.Probes{
				Time: &sqliprofile.TimeProbes{
					DelayPayload:         "time-delay-v1",
					ControlPayload:       "time-control-v1",
					ExpectedDelaySeconds: 0.25,
				},
			},
			Limits: sqliprofile.Limits{MaxRequests: 9, RequestsPerSecond: 2.0, TimeoutSeconds: 1.0},
		},
	}

	got, err := renderV2CaseSet(renderV2Input{
		identityID:       "reviewed-user",
		expectedVerdict:  "not_detected",
		targetURL:        "http://127.0.0.1:8080/items",
		allowedOrigin:    "http://127.0.0.1:8080",
		params:           []materialParameter{{name: "q", value: "sample"}, {name: "tag", value: "café"}},
		selectedName:     "q",
		occurrence:       0,
		mode:             sqliprofile.ModeReplace,
		path:             "/items",
		environmentClass: "isolated_test",
		profileID:        "acceptance-v1",
		reviewMeta: generationManifestReview{
			SchemaVersion:     draftReviewSchemaVersion,
			ReportType:        "discovery_draft_review",
			GeneratorVersion:  GeneratorVersion,
			SpecSHA256:        digestBytes(spec),
			DraftBundleSHA256: digestBytes(draft),
			ReviewSHA256:      digestBytes(regenerated),
			InputID:           inputID,
		},
		expansions: expansions,
	})
	if err != nil {
		t.Fatalf("renderV2CaseSet: %v", err)
	}
	if !bytes.Equal(got.Manifest, wantManifest) {
		t.Fatalf("rendered manifest differs from golden:\ngot:  %s\nwant: %s", got.Manifest, wantManifest)
	}
	for _, c := range got.Cases {
		wantCase := read(c.File)
		if !bytes.Equal(c.Content, wantCase) {
			t.Fatalf("rendered case %s differs from golden:\ngot:\n%s\nwant:\n%s", c.File, c.Content, wantCase)
		}
	}
}

func buildV2Fixture(t *testing.T, specJSON, answersJSON string) (*Document, []byte, []byte, []byte, string) {
	t.Helper()
	doc, err := ParseDocument(t.Context(), []byte(specJSON), "openapi.json")
	if err != nil {
		t.Fatalf("ParseDocument: %v", err)
	}
	inv, err := doc.Inventory(t.Context())
	if err != nil {
		t.Fatalf("Inventory: %v", err)
	}
	var inputID string
	for _, op := range inv.Operations {
		for _, in := range op.Inputs {
			if in.Location == "query" && in.Compatible {
				inputID = in.ID
				break
			}
		}
		if inputID != "" {
			break
		}
	}
	if inputID == "" {
		t.Fatal("no compatible query input in fixture spec")
	}
	if err := inv.Select([]string{inputID}); err != nil {
		t.Fatalf("Select: %v", err)
	}
	draft, err := MarshalArtifact(inv.DraftBundle())
	if err != nil {
		t.Fatalf("MarshalArtifact(draft): %v", err)
	}
	review, err := doc.ReviewDraft(t.Context(), draft, inputID, []byte(answersJSON))
	if err != nil {
		t.Fatalf("ReviewDraft: %v", err)
	}
	return doc, draft, []byte(answersJSON), review, inputID
}

func makeV2Config(inputID, profile, mode, checksTOML string) []byte {
	return []byte(`config_version = 1
input_id = "` + inputID + `"
identity_id = "reviewed-user"
environment_class = "isolated_test"
profile = "` + profile + `"
checks = ` + checksTOML + `

[target]
url = "http://127.0.0.1:8080/items"
allowed_origin = "http://127.0.0.1:8080"

[injection]
mode = "` + mode + `"

[review]
side_effect = "no_side_effect"
side_effect_confirmed = true
synthetic_non_secret_values_confirmed = true
`)
}

func TestGenerateGetQueryCasesNormalOrderingAndScalars(t *testing.T) {
	const spec = `{"openapi":"3.1.0","info":{"title":"gen","version":"1"},"paths":{"/items":{"get":{"parameters":[` +
		`{"name":"q","in":"query","required":true,"schema":{"type":"string"}},` +
		`{"name":"flag","in":"query","required":true,"schema":{"type":"boolean"}},` +
		`{"name":"count","in":"query","required":true,"schema":{"type":"integer"}},` +
		`{"name":"ratio","in":"query","required":true,"schema":{"type":"number"}},` +
		`{"name":"skip","in":"query","required":false,"schema":{"type":"string"}},` +
		`{"name":"label","in":"query","required":false,"schema":{"type":"string"}}` +
		`],"responses":{"200":{"description":"OK"}}}}}}`
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{` +
		`"q":{"value":"sample"},` +
		`"flag":{"value":true},` +
		`"count":{"value":42},` +
		`"ratio":{"value":2.0},` +
		`"skip":{"omit":true},` +
		`"label":{"value":"café"}}}`

	doc, draft, ans, review, inputID := buildV2Fixture(t, spec, answers)
	// Reverse check order in config to verify canonical unit order: boolean, error, time.
	cfg := makeV2Config(inputID, "mysql.string-quoted.v1", "append", `["sqli.time", "sqli.error", "sqli.boolean"]`)

	first, err := doc.GenerateGetQueryCases(t.Context(), draft, ans, review, cfg)
	if err != nil {
		t.Fatalf("GenerateGetQueryCases: %v", err)
	}
	second, err := doc.GenerateGetQueryCases(t.Context(), draft, ans, review, cfg)
	if err != nil {
		t.Fatalf("second GenerateGetQueryCases: %v", err)
	}
	if !bytes.Equal(first.Manifest, second.Manifest) || len(first.Cases) != 3 {
		t.Fatalf("generation is not deterministic or wrong count: %d", len(first.Cases))
	}
	wantOrder := []sqliprofile.Check{sqliprofile.CheckBoolean, sqliprofile.CheckError, sqliprofile.CheckTime}
	for i, c := range first.Cases {
		if c.Type != wantOrder[i] {
			t.Fatalf("case[%d].Type = %s; want %s", i, c.Type, wantOrder[i])
		}
		if !bytes.Equal(c.Content, second.Cases[i].Content) {
			t.Fatalf("case[%d] bytes not deterministic", i)
		}
		// Verify scalar encoding, omitted param exclusion, and unescaped UTF-8.
		text := string(c.Content)
		if !strings.Contains(text, `["count", "42"]`) ||
			!strings.Contains(text, `["flag", "true"]`) ||
			!strings.Contains(text, `["label", "café"]`) ||
			!strings.Contains(text, `["q", "sample"]`) ||
			!strings.Contains(text, `["ratio", "2.0"]`) {
			t.Fatalf("unexpected encoded params in case:\n%s", text)
		}
		if strings.Contains(text, `"skip"`) {
			t.Fatalf("omitted optional parameter leaked into case:\n%s", text)
		}
	}

	// Reformatting review JSON (whitespace + canonical key order) must produce
	// identical manifest and review_sha256.
	canonical, err := strictjson.Canonicalize(review)
	if err != nil {
		t.Fatalf("Canonicalize(review): %v", err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, canonical, "", "  "); err != nil {
		t.Fatalf("json.Indent: %v", err)
	}
	reformatted, err := doc.GenerateGetQueryCases(t.Context(), draft, ans, indented.Bytes(), cfg)
	if err != nil {
		t.Fatalf("GenerateGetQueryCases(reformatted review): %v", err)
	}
	if !bytes.Equal(reformatted.Manifest, first.Manifest) {
		t.Fatal("reformatted review changed manifest or review_sha256")
	}
}

func TestGenerateGetQueryCasesRejections(t *testing.T) {
	const spec = `{"openapi":"3.1.0","info":{"title":"gen","version":"1"},"paths":{"/items":{"get":{"parameters":[{"name":"q","in":"query","required":false,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK"}}}}}}`
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"sample"}}}`
	doc, draft, ans, review, inputID := buildV2Fixture(t, spec, answers)
	validCfg := makeV2Config(inputID, "mysql.string-quoted.v1", "replace", `["sqli.boolean", "sqli.error", "sqli.time"]`)

	// Build a second spec with stale digest.
	staleDoc, err := ParseDocument(t.Context(), []byte(strings.Replace(spec, `"gen"`, `"gen2"`, 1)), "openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := staleDoc.GenerateGetQueryCases(t.Context(), draft, ans, review, validCfg); err == nil {
		t.Fatal("stale OpenAPI spec was accepted")
	}

	// Omitted selected parameter must be rejected.
	omittedAnswers := []byte(`{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"omit":true}}}`)
	omittedReview, err := doc.ReviewDraft(t.Context(), draft, inputID, omittedAnswers)
	if err != nil {
		t.Fatalf("ReviewDraft(omitted): %v", err)
	}
	if _, err := doc.GenerateGetQueryCases(t.Context(), draft, omittedAnswers, omittedReview, validCfg); err == nil {
		t.Fatal("omitted selected input was accepted")
	}

	// Path template must fail closed.
	const templateSpec = `{"openapi":"3.1.0","info":{"title":"tpl","version":"1"},"paths":{"/items/{id}":{"get":{"parameters":[{"name":"q","in":"query","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK"}}}}}}`
	tplDoc, tplDraft, tplAns, tplReview, tplInputID := buildV2Fixture(t, templateSpec, answers)
	tplCfg := bytes.Replace(makeV2Config(tplInputID, "mysql.string-quoted.v1", "append", `["sqli.boolean"]`),
		[]byte("/items"), []byte("/items/%7Bid%7D"), 1)
	if _, err := tplDoc.GenerateGetQueryCases(t.Context(), tplDraft, tplAns, tplReview, tplCfg); err == nil {
		t.Fatal("path template operation was accepted")
	}

	const sentinel = "DIAGNOSTIC-SENTINEL-VALUE"
	cases := []struct {
		name    string
		draft   []byte
		answers []byte
		review  []byte
		config  []byte
	}{
		{"tampered review", draft, ans, bytes.Replace(review, []byte("not_detected"), []byte("vulnerable"), 1), validCfg},
		{"mismatched input_id", draft, ans, review, bytes.Replace(validCfg, []byte(inputID), []byte("input-00000000000000000000000000000000"), 1)},
		{"unknown config key", draft, ans, review, append(bytes.Clone(validCfg), []byte("\nextra = true\n")...)},
		{"wrong config version", draft, ans, review, bytes.Replace(validCfg, []byte("config_version = 1"), []byte("config_version = 2"), 1)},
		{"unconfirmed side effect", draft, ans, review, bytes.Replace(validCfg, []byte("side_effect_confirmed = true"), []byte("side_effect_confirmed = false"), 1)},
		{"unknown side effect", draft, ans, review, bytes.Replace(validCfg, []byte(`side_effect = "no_side_effect"`), []byte(`side_effect = "unknown"`), 1)},
		{"unconfirmed non-secret", draft, ans, review, bytes.Replace(validCfg, []byte("synthetic_non_secret_values_confirmed = true"), []byte("synthetic_non_secret_values_confirmed = false"), 1)},
		{"duplicate checks", draft, ans, review, makeV2Config(inputID, "mysql.string-quoted.v1", "replace", `["sqli.boolean", "sqli.boolean"]`)},
		{"empty checks", draft, ans, review, makeV2Config(inputID, "mysql.string-quoted.v1", "replace", `[]`)},
		{"unsupported check", draft, ans, review, makeV2Config(inputID, "mysql.string-quoted.v1", "replace", `["sqli.union"]`)},
		{"sqlite time rejected", draft, ans, review, makeV2Config(inputID, "sqlite.string-quoted.v1", "replace", `["sqli.time"]`)},
		{"unknown profile", draft, ans, review, makeV2Config(inputID, sentinel+".string-quoted.v1", "replace", `["sqli.boolean"]`)},
		{"url path mismatch", draft, ans, review, bytes.Replace(validCfg, []byte("http://127.0.0.1:8080/items"), []byte("http://127.0.0.1:8080/other"), 1)},
		{"url with query", draft, ans, review, bytes.Replace(validCfg, []byte("http://127.0.0.1:8080/items"), []byte("http://127.0.0.1:8080/items?a=1"), 1)},
		{"url with userinfo", draft, ans, review, bytes.Replace(validCfg, []byte("http://127.0.0.1:8080/items"), []byte("http://"+sentinel+"@127.0.0.1:8080/items"), 1)},
		{"origin mismatch", draft, ans, review, bytes.Replace(validCfg, []byte(`allowed_origin = "http://127.0.0.1:8080"`), []byte(`allowed_origin = "http://127.0.0.1:9090"`), 1)},
		{"invalid identity_id", draft, ans, review, bytes.Replace(validCfg, []byte(`identity_id = "reviewed-user"`), []byte(`identity_id = "bad `+sentinel+`"`), 1)},
		{"invalid environment_class", draft, ans, review, bytes.Replace(validCfg, []byte(`environment_class = "isolated_test"`), []byte(`environment_class = "BAD_`+sentinel+`"`), 1)},
		{"invalid mode", draft, ans, review, makeV2Config(inputID, "mysql.string-quoted.v1", "prepend", `["sqli.boolean"]`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := doc.GenerateGetQueryCases(t.Context(), tc.draft, tc.answers, tc.review, tc.config)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if strings.Contains(err.Error(), sentinel) {
				t.Fatalf("diagnostic leaked sentinel: %v", err)
			}
		})
	}
}

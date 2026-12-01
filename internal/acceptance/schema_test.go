package acceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/report"
	"github.com/natori-hrj/vintar/internal/strictjson"
	"github.com/pelletier/go-toml/v2"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	schemaURL   = "https://github.com/natori-hrj/vintar/blob/main/schemas/"
	batchSchema = "regression-batch-report-v1.schema.json"
	caseSchema  = "regression-case-v2.schema.json"
	inventoryV1 = "openapi-post-json-inventory-v1.schema.json"
	inventoryV2 = "openapi-post-json-inventory-v2.schema.json"
	reviewV1    = "post-json-discovery-review-v1.schema.json"
	reviewV2    = "post-json-discovery-review-v2.schema.json"
)

type offlineLoader struct{}

func (offlineLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("schema resource is not registered locally: %s", url)
}

func decodeSchemaJSON(t *testing.T, label string, data []byte) any {
	t.Helper()
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode %s: %v", label, err)
	}
	return value
}

func publishedSchemas(t *testing.T, root string) map[string]*jsonschema.Schema {
	t.Helper()
	return compilePublishedSchemas(t, root, batchSchema, caseSchema, inventoryV1, inventoryV2, reviewV1, reviewV2)
}

func compilePublishedSchemas(t *testing.T, root string, names ...string) map[string]*jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(offlineLoader{})
	for _, name := range names {
		path := "schemas/" + name
		doc := decodeSchemaJSON(t, path, readFixture(t, root, path))
		object, ok := doc.(map[string]any)
		if !ok || object["$id"] != schemaURL+name {
			t.Fatalf("unexpected published id in %s", path)
		}
		if err := compiler.AddResource(schemaURL+name, doc); err != nil {
			t.Fatalf("register %s: %v", path, err)
		}
	}
	compiled := make(map[string]*jsonschema.Schema, len(names))
	for _, name := range names {
		schema, err := compiler.Compile(schemaURL + name)
		if err != nil {
			t.Fatalf("compile %s from local resources: %v", name, err)
		}
		compiled[name] = schema
	}
	return compiled
}

func fixtureObject(t *testing.T, label string, value any) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("%s is not a JSON object", label)
	}
	return object
}

func TestPublishedSchemas(t *testing.T) {
	root := repoRoot(t)
	schemas := publishedSchemas(t, root)
	for _, tc := range []struct {
		name, path, member, schema string
	}{
		{"legacy-batch", "tests/fixtures/regression-batch-report-v1-legacy.json", "", batchSchema},
		{"inventory-v1", "tests/fixtures/post-json-inventory-v1.json", "", inventoryV1},
		{"inventory-v2-candidate", "tests/golden/cli/inventory-post-json/success.json", "report_json", inventoryV2},
		{"inventory-v2-empty", "tests/golden/cli/inventory-post-json/empty.json", "report_json", inventoryV2},
		{"review-v2", "tests/golden/cli/review-post-json/success.json", "review_json", reviewV2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := decodeSchemaJSON(t, tc.path, readFixture(t, root, tc.path))
			if tc.member != "" {
				value = fixtureObject(t, tc.path, value)[tc.member]
			}
			object := fixtureObject(t, tc.path, value)
			schema := schemas[tc.schema]
			if err := schema.Validate(object); err != nil {
				t.Fatalf("%s (%s): %v", tc.path, tc.schema, err)
			}
			if tc.name == "inventory-v2-candidate" {
				operations := object["operations"].([]any)
				if len(operations) != 1 {
					t.Fatalf("candidate golden has %d operations; want 1", len(operations))
				}
				candidates := operations[0].(map[string]any)["review_candidates"].([]any)
				if len(candidates) != 1 {
					t.Fatalf("candidate golden has %d review candidates; want 1", len(candidates))
				}
				candidates[0].(map[string]any)["approval"] = "approved"
				if err := schema.Validate(object); err == nil {
					t.Error("inventory v2 schema accepted an approved candidate")
				}
				return
			}
			// Mutate only the decoded copy. Every one of these schemas requires
			// the version field and its exact published value.
			object["schema_version"] = "invalid"
			if err := schema.Validate(object); err == nil {
				t.Errorf("%s accepted a deliberately invalid schema_version", tc.schema)
			}
		})
	}

	t.Run("verify-stdout", func(t *testing.T) {
		paths, err := filepath.Glob(filepath.Join(root, "tests", "golden", "cli", "verify", "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		validated := 0
		for _, path := range paths {
			name := filepath.Base(path)
			if name == "authorization-required.json" {
				continue // Intentionally no report; replayed by TestProductBinary.
			}
			validated++
			t.Run(name, func(t *testing.T) {
				rel := "tests/golden/cli/verify/" + name
				data := readFixture(t, root, rel)
				golden := fixtureObject(t, rel, decodeSchemaJSON(t, rel, data))
				stdout := fixtureObject(t, rel+" stdout_json", golden["stdout_json"])
				if err := schemas[batchSchema].Validate(stdout); err != nil {
					t.Fatal(err)
				}
				var capture struct {
					ExitCode int          `json:"exit_code"`
					Batch    report.Batch `json:"stdout_json"`
				}
				if err := json.Unmarshal(data, &capture); err != nil {
					t.Fatal(err)
				}
				if err := capture.Batch.ValidateSummary(capture.ExitCode); err != nil {
					t.Fatal(err)
				}
			})
		}
		if validated == 0 {
			t.Fatal("no released verify reports found")
		}
	})

	t.Run("case-v2", func(t *testing.T) {
		published := readFixture(t, root, "schemas/"+caseSchema)
		packaged := readFixture(t, root, "tests/fixtures/regression-case-v2-python-release.schema.json")
		if !bytes.Equal(published, packaged) {
			t.Fatal("packaged and published v2 case schemas differ")
		}
		for _, name := range []string{"boolean", "time", "error"} {
			t.Run(name, func(t *testing.T) {
				path := "tests/golden/cases/post-json-" + name + "-v2.toml"
				fixture := readFixture(t, root, path)
				parsed, err := casefile.Parse(fixture)
				if err != nil {
					t.Fatalf("parse released case: %v", err)
				}
				if parsed.Version != casefile.Version2 || parsed.Request.Method != casefile.POST ||
					parsed.Check != casefile.Check("sqli."+name) {
					t.Fatal("parsed case has wrong version, method, or check type")
				}
				var doc map[string]any
				if err := toml.Unmarshal(fixture, &doc); err != nil {
					t.Fatalf("decode TOML %s: %v", path, err)
				}
				data, err := json.Marshal(doc)
				if err != nil {
					t.Fatalf("map case TOML to JSON: %v", err)
				}
				value := decodeSchemaJSON(t, path, data)
				if err := schemas[caseSchema].Validate(value); err != nil {
					t.Fatalf("validate %s: %v", path, err)
				}
				delete(fixtureObject(t, path, value), "request")
				if err := schemas[caseSchema].Validate(value); err == nil {
					t.Error("v2 case schema accepted a missing request table")
				}
			})
		}
	})

	t.Run("get-query-generation-contract", func(t *testing.T) {
		manifestPath := "tests/golden/generation/get-query/manifest-v1.json"
		manifestBytes := readFixture(t, root, manifestPath)
		var manifest struct {
			SchemaVersion    int    `json:"schema_version"`
			ReportType       string `json:"report_type"`
			GeneratorVersion int    `json:"generator_version"`
			Review           struct {
				SchemaVersion     int    `json:"schema_version"`
				ReportType        string `json:"report_type"`
				GeneratorVersion  int    `json:"generator_version"`
				SpecSHA256        string `json:"spec_sha256"`
				DraftBundleSHA256 string `json:"draft_bundle_sha256"`
				ReviewSHA256      string `json:"review_sha256"`
				InputID           string `json:"input_id"`
			} `json:"review"`
			Cases []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				UnitSHA256 string `json:"unit_sha256"`
				File       string `json:"file"`
				SHA256     string `json:"sha256"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(manifestBytes, &manifest); err != nil ||
			manifest.SchemaVersion != 1 || manifest.ReportType != "get_query_case_generation" || manifest.GeneratorVersion != 1 ||
			manifest.Review.SchemaVersion != 2 || manifest.Review.ReportType != "discovery_draft_review" ||
			manifest.Review.GeneratorVersion != 1 || len(manifest.Review.SpecSHA256) != 64 ||
			len(manifest.Review.DraftBundleSHA256) != 64 || len(manifest.Review.ReviewSHA256) != 64 ||
			manifest.Review.InputID == "" || len(manifest.Cases) != 3 {
			t.Fatalf("invalid generation manifest: %+v, %v", manifest, err)
		}
		encodedManifest, err := json.Marshal(manifest)
		if err != nil || !bytes.Equal(append(encodedManifest, '\n'), manifestBytes) {
			t.Fatalf("generation manifest format or key order differs from contract: %v", err)
		}
		base := "tests/golden/generation/get-query/"
		spec := readFixture(t, root, base+"openapi.json")
		draft := readFixture(t, root, base+"draft-v2.json")
		answers := readFixture(t, root, base+"answers-v1.json")
		review := readFixture(t, root, base+"review-v2.json")
		document, err := discovery.ParseDocument(t.Context(), spec, "openapi.json")
		if err != nil {
			t.Fatalf("parse acceptance OpenAPI document: %v", err)
		}
		regenerated, err := document.ReviewDraft(t.Context(), draft, manifest.Review.InputID, answers)
		if err != nil {
			t.Fatalf("acceptance review does not regenerate: %v", err)
		}
		suppliedCanonical, suppliedErr := strictjson.Canonicalize(review)
		regeneratedCanonical, regeneratedErr := strictjson.Canonicalize(regenerated)
		if suppliedErr != nil || regeneratedErr != nil || !bytes.Equal(suppliedCanonical, regeneratedCanonical) {
			t.Fatalf("acceptance review does not match regenerated canonical JSON: %v, %v", suppliedErr, regeneratedErr)
		}
		var reformattedReview bytes.Buffer
		if err := json.Indent(&reformattedReview, suppliedCanonical, "", "  "); err != nil {
			t.Fatalf("reformat canonical review JSON: %v", err)
		}
		reformattedCanonical, err := strictjson.Canonicalize(reformattedReview.Bytes())
		if err != nil || !bytes.Equal(reformattedCanonical, regeneratedCanonical) {
			t.Fatalf("reformatted review JSON should remain canonically equal: %v", err)
		}
		var reviewProvenance struct {
			ExpectedVerdict   string `json:"expected_verdict"`
			SchemaVersion     int    `json:"schema_version"`
			ReportType        string `json:"report_type"`
			GeneratorVersion  int    `json:"generator_version"`
			SpecSHA256        string `json:"spec_sha256"`
			DraftBundleSHA256 string `json:"draft_bundle_sha256"`
			InputID           string `json:"input_id"`
		}
		reviewSHA256 := fmt.Sprintf("%x", sha256.Sum256(regenerated))
		if err := json.Unmarshal(review, &reviewProvenance); err != nil ||
			reviewProvenance.SchemaVersion != manifest.Review.SchemaVersion ||
			reviewProvenance.ReportType != manifest.Review.ReportType ||
			reviewProvenance.GeneratorVersion != manifest.Review.GeneratorVersion ||
			reviewProvenance.SpecSHA256 != manifest.Review.SpecSHA256 ||
			reviewProvenance.DraftBundleSHA256 != manifest.Review.DraftBundleSHA256 ||
			reviewProvenance.InputID != manifest.Review.InputID || reviewSHA256 != manifest.Review.ReviewSHA256 {
			t.Fatalf("manifest review provenance differs from review: %+v, %v", reviewProvenance, err)
		}
		var draftDoc struct {
			Operations []struct {
				Method          string `json:"method"`
				Path            string `json:"path"`
				QueryParameters []struct {
					Name    string `json:"name"`
					InputID string `json:"input_id"`
				} `json:"query_parameters"`
			} `json:"operations"`
		}
		if err := json.Unmarshal(draft, &draftDoc); err != nil || len(draftDoc.Operations) != 1 {
			t.Fatalf("invalid acceptance draft bundle: %+v, %v", draftDoc, err)
		}
		var answersDoc struct {
			Parameters map[string]struct {
				Value string `json:"value"`
			} `json:"parameters"`
		}
		if err := json.Unmarshal(answers, &answersDoc); err != nil {
			t.Fatalf("invalid acceptance answers: %v", err)
		}
		operation := draftDoc.Operations[0]
		var selectedParam string
		wantParams := make([]casefile.QueryPair, 0, len(operation.QueryParameters))
		for _, param := range operation.QueryParameters {
			if param.InputID == manifest.Review.InputID {
				selectedParam = param.Name
			}
			wantParams = append(wantParams, casefile.QueryPair{
				Name:  param.Name,
				Value: answersDoc.Parameters[param.Name].Value,
			})
		}
		if operation.Method != "GET" || operation.Path != "/items" || selectedParam == "" {
			t.Fatalf("unexpected acceptance draft operation: %+v", operation)
		}
		var config map[string]any
		if err := toml.Unmarshal(readFixture(t, root, base+"config-v1.toml"), &config); err != nil ||
			config["config_version"] != int64(1) || config["input_id"] != manifest.Review.InputID ||
			config["profile"] != "acceptance-v1" {
			t.Fatalf("generation config does not match contract header: %+v, %v", config, err)
		}
		configTarget, _ := config["target"].(map[string]any)
		configInjection, _ := config["injection"].(map[string]any)
		configReview, _ := config["review"].(map[string]any)
		configChecks, _ := config["checks"].([]any)
		wantTypes := []string{"sqli.boolean", "sqli.error", "sqli.time"}
		if len(configChecks) != len(wantTypes) {
			t.Fatalf("generation config checks = %+v; want %v", configChecks, wantTypes)
		}
		for i, want := range wantTypes {
			if configChecks[i] != want {
				t.Fatalf("generation config checks[%d] = %v; want %s", i, configChecks[i], want)
			}
		}
		if config["identity_id"] != "reviewed-user" || config["environment_class"] != "isolated_test" ||
			configTarget["url"] != "http://127.0.0.1:8080/items" ||
			configTarget["allowed_origin"] != "http://127.0.0.1:8080" ||
			configInjection["mode"] != "replace" ||
			configReview["side_effect"] != "no_side_effect" || configReview["side_effect_confirmed"] != true ||
			configReview["synthetic_non_secret_values_confirmed"] != true {
			t.Fatalf("generation config lacks required fields or review attestations: %+v", config)
		}
		publishedDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(publishedDir, "manifest-v1.json"), manifestBytes, 0o600); err != nil {
			t.Fatalf("stage acceptance manifest: %v", err)
		}
		wantBatchIDs := make([]string, 0, len(manifest.Cases))
		for index, entry := range manifest.Cases {
			wantBatchIDs = append(wantBatchIDs, entry.ID)
			t.Run(entry.Type, func(t *testing.T) {
				if entry.Type != wantTypes[index] || entry.File != entry.ID+".toml" {
					t.Fatalf("unstable generation order or file name: %+v", entry)
				}
				path := base + entry.File
				fixture := readFixture(t, root, path)
				if err := os.WriteFile(filepath.Join(publishedDir, entry.File), fixture, 0o600); err != nil {
					t.Fatalf("stage acceptance case: %v", err)
				}
				if got := fmt.Sprintf("%x", sha256.Sum256(fixture)); got != entry.SHA256 {
					t.Fatalf("case digest = %s, manifest has %s", got, entry.SHA256)
				}
				if !bytes.Contains(fixture, []byte(`["tag", "café"]`)) ||
					bytes.Contains(fixture, []byte(`\u00e9`)) || bytes.Contains(fixture, []byte(`\u00E9`)) {
					t.Fatalf("case %s does not emit non-ASCII UTF-8 string directly", path)
				}
				parsed, err := casefile.Parse(fixture)
				if err != nil {
					t.Fatalf("parse generation example: %v", err)
				}
				if parsed.Version != casefile.Version2 || parsed.Request.Method != casefile.GET ||
					parsed.ID != entry.ID || parsed.Check != casefile.Check(entry.Type) {
					t.Fatal("generated example has wrong version, method, or check type")
				}
				if parsed.IdentityID == nil || *parsed.IdentityID != config["identity_id"] ||
					string(parsed.ExpectedVerdict) != reviewProvenance.ExpectedVerdict ||
					parsed.Request.URL != configTarget["url"] ||
					parsed.Request.AllowedOrigin != configTarget["allowed_origin"] ||
					!slices.Equal(parsed.Request.Params, wantParams) ||
					parsed.Injection.Query == nil || parsed.Injection.Query.Name != selectedParam ||
					parsed.Injection.Query.Occurrence != 0 ||
					string(parsed.Injection.Query.Mode) != configInjection["mode"] ||
					parsed.Approval == nil || parsed.Approval.Method != casefile.GET ||
					parsed.Approval.Path != operation.Path ||
					parsed.Approval.EnvironmentClass != config["environment_class"] {
					t.Fatalf("generated example disagrees with reviewed inputs or config: %+v", parsed)
				}
				var doc map[string]any
				if err := toml.Unmarshal(fixture, &doc); err != nil {
					t.Fatalf("decode TOML %s: %v", path, err)
				}
				delete(doc, "id")
				preserveTOMLFloatKinds(doc)
				data, err := json.Marshal(doc)
				if err != nil {
					t.Fatalf("map case TOML to JSON: %v", err)
				}
				canonical, err := strictjson.Canonicalize(data)
				if err != nil {
					t.Fatalf("canonicalize generation unit: %v", err)
				}
				unitSHA256 := fmt.Sprintf("%x", sha256.Sum256(canonical))
				if unitSHA256 != entry.UnitSHA256 || entry.ID != "case-"+unitSHA256[:32] {
					t.Fatalf("generation unit digest or case ID mismatch: %s, %+v", unitSHA256, entry)
				}
				doc["id"] = entry.ID
				if err := schemas[caseSchema].Validate(doc); err != nil {
					t.Fatalf("validate %s: %v", path, err)
				}
			})
		}
		publishedRoot, err := os.OpenRoot(publishedDir)
		if err != nil {
			t.Fatalf("open staged generation directory: %v", err)
		}
		defer publishedRoot.Close()
		batch, err := casefile.LoadBatch(t.Context(), publishedRoot, ".", 48)
		if err != nil {
			t.Fatalf("load published generation directory as batch: %v", err)
		}
		gotBatchIDs := make([]string, 0, len(batch))
		for _, item := range batch {
			gotBatchIDs = append(gotBatchIDs, item.ID)
		}
		slices.Sort(wantBatchIDs)
		if !slices.Equal(gotBatchIDs, wantBatchIDs) {
			t.Fatalf("loaded batch IDs = %v; want %v", gotBatchIDs, wantBatchIDs)
		}
	})
}

func preserveTOMLFloatKinds(value any) {
	switch value := value.(type) {
	case map[string]any:
		for key, item := range value {
			if number, ok := item.(float64); ok {
				literal := strconv.FormatFloat(number, 'f', -1, 64)
				if !strings.Contains(literal, ".") {
					literal += ".0"
				}
				value[key] = json.Number(literal)
				continue
			}
			preserveTOMLFloatKinds(item)
		}
	case []any:
		for _, item := range value {
			preserveTOMLFloatKinds(item)
		}
	}
}

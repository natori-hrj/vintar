package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/strictjson"
)

func buildPostJSONFixtureChain(t *testing.T, envClass string, baselineBodyJSON string) (spec, inventory, answers, review, config []byte, candidateID string) {
	t.Helper()
	spec = []byte(`{
		"openapi": "3.1.0",
		"info": {"title": "POST JSON generation test", "version": "1"},
		"paths": {
			"/items/search": {
				"post": {
					"requestBody": {
						"required": true,
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {
										"filter": {
											"type": "object",
											"properties": {
												"query": {"type": "string"},
												"limit": {"type": "integer"},
												"ratio": {"type": "number"},
												"active": {"type": "boolean"},
												"cursor": {"type": "null"}
											}
										},
										"tags": {
											"type": "array",
											"items": {"type": "string"}
										}
									}
								}
							}
						}
					},
					"responses": {"200": {"description": "OK"}}
				}
			}
		}
	}`)

	var err error
	inventory, _, err = BuildPostJSONInventoryContext(t.Context(), spec, "openapi.json")
	if err != nil {
		t.Fatalf("BuildPostJSONInventoryContext: %v", err)
	}

	var inv struct {
		Operations []struct {
			Fields []struct {
				Pointer    string `json:"json_pointer"`
				Schema     string `json:"schema_pointer"`
				Definition string `json:"schema_definition_pointer"`
			} `json:"fields"`
			Candidates []struct {
				ID     string `json:"candidate_id"`
				Digest string `json:"operation_definition_sha256"`
			} `json:"review_candidates"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(inventory, &inv); err != nil {
		t.Fatalf("decode inventory: %v", err)
	}
	if len(inv.Operations) != 1 || len(inv.Operations[0].Candidates) < 1 {
		t.Fatalf("unexpected inventory: %s", inventory)
	}
	// Find the /filter/query field and its candidate.
	var schemaPtr, defPtr, opDigest string
	for _, f := range inv.Operations[0].Fields {
		if f.Pointer == "/filter/query" {
			schemaPtr = f.Schema
			defPtr = f.Definition
			break
		}
	}
	if schemaPtr == "" {
		t.Fatalf("field /filter/query not found in inventory: %s", inventory)
	}
	// Match candidate ID for /filter/query.
	postInv, _, err := analyzePostSpec(t.Context(), spec, "openapi.json")
	if err != nil {
		t.Fatalf("analyzePostSpec: %v", err)
	}
	for _, f := range postInv.Operations[0].Fields {
		if f.Pointer == "/filter/query" {
			candidateID, err = postCandidateID(postInv.Operations[0].Path, f)
			if err != nil {
				t.Fatalf("postCandidateID: %v", err)
			}
		}
	}
	for _, c := range inv.Operations[0].Candidates {
		if c.ID == candidateID {
			opDigest = c.Digest
			break
		}
	}
	if candidateID == "" || opDigest == "" {
		t.Fatalf("candidate for /filter/query not found")
	}

	parsedBaseline, err := strictjson.Parse([]byte(baselineBodyJSON))
	if err != nil {
		t.Fatalf("parse baseline: %v", err)
	}
	var canonBuf bytes.Buffer
	if err := strictjson.NewEncoder(&canonBuf, nil).Value(parsedBaseline); err != nil {
		t.Fatalf("canonicalize baseline: %v", err)
	}
	bodyDigest := digestBytes(canonBuf.Bytes())

	answers = []byte(fmt.Sprintf(`{
		"version": 1,
		"candidate_id": %q,
		"identity_id": "reviewed-user",
		"operation_definition_sha256": %q,
		"schema_pointer": %q,
		"schema_definition_pointer": %q,
		"baseline": {
			"value": %s,
			"body_sha256": %q
		},
		"concrete_pointer": "/filter/query",
		"operation_approved": true,
		"side_effect": {"class": "no_side_effect", "confirmed": true},
		"environment": {"class": %q, "confirmed": true}
	}`, candidateID, opDigest, schemaPtr, defPtr, baselineBodyJSON, bodyDigest, envClass))

	review, gotID, err := BuildPostJSONReviewContext(t.Context(), spec, "openapi.json", inventory, answers)
	if err != nil {
		t.Fatalf("BuildPostJSONReviewContext: %v", err)
	}
	if gotID != candidateID {
		t.Fatalf("review candidateID = %q; want %q", gotID, candidateID)
	}

	config = []byte(fmt.Sprintf(`config_version = 1
candidate_id = %q
identity_id = "reviewed-user"
environment_class = %q
expected_verdict = "not_detected"
profile = "postgresql.string-quoted.v1"
checks = ["sqli.boolean", "sqli.error", "sqli.time"]

[target]
url = "http://127.0.0.1:8080/items/search"
allowed_origin = "http://127.0.0.1:8080"

[injection]
mode = "replace"

[review]
side_effect = "no_side_effect"
side_effect_confirmed = true
synthetic_non_secret_values_confirmed = true
`, candidateID, envClass))

	return spec, inventory, answers, review, config, candidateID
}

func TestGeneratePostJSONCasesDeterministic(t *testing.T) {
	const baseline = `{"filter":{"query":"sample","limit":10,"ratio":1.5,"active":true,"cursor":null},"tags":["alpha","beta"]}`
	spec, inventory, answers, review, config, candidateID := buildPostJSONFixtureChain(t, "isolated_test", baseline)

	first, err := GeneratePostJSONCases(t.Context(), spec, "openapi.json", inventory, answers, review, config)
	if err != nil {
		t.Fatalf("GeneratePostJSONCases: %v", err)
	}
	second, err := GeneratePostJSONCases(t.Context(), spec, "openapi.json", inventory, answers, review, config)
	if err != nil {
		t.Fatalf("second GeneratePostJSONCases: %v", err)
	}

	// Reformatting the review JSON (compacting whitespace / different formatting)
	// must still produce byte-for-byte identical manifest, ReviewSHA256, and cases.
	var compactReview bytes.Buffer
	if err := json.Compact(&compactReview, review); err != nil {
		t.Fatalf("compact review: %v", err)
	}
	reformatted, err := GeneratePostJSONCases(t.Context(), spec, "openapi.json", inventory, answers, compactReview.Bytes(), config)
	if err != nil {
		t.Fatalf("reformatted GeneratePostJSONCases: %v", err)
	}
	if reformatted.ReviewSHA256 != first.ReviewSHA256 || !bytes.Equal(reformatted.Manifest, first.Manifest) {
		t.Fatalf("reformatted review changed manifest or ReviewSHA256: got=%q want=%q", reformatted.ReviewSHA256, first.ReviewSHA256)
	}

	if first.CandidateID != candidateID || first.ProfileID != "postgresql.string-quoted.v1" || first.ManifestFile != "manifest-v1.json" {
		t.Fatalf("unexpected metadata: %+v", first)
	}
	if len(first.Cases) != 3 {
		t.Fatalf("got %d cases; want 3", len(first.Cases))
	}
	if !bytes.Equal(first.Manifest, second.Manifest) {
		t.Fatal("manifest bytes are not deterministic")
	}
	for i := range first.Cases {
		if first.Cases[i].ID != second.Cases[i].ID || !bytes.Equal(first.Cases[i].Content, second.Cases[i].Content) {
			t.Fatalf("case %d is not deterministic", i)
		}
		if !strings.Contains(string(first.Cases[i].Content), `method = "POST"`) ||
			!strings.Contains(string(first.Cases[i].Content), `pointer = "/filter/query"`) ||
			!strings.Contains(string(first.Cases[i].Content), `side_effect = "no_side_effect"`) ||
			!strings.Contains(string(first.Cases[i].Content), `environment_class = "isolated_test"`) ||
			!strings.Contains(string(first.Cases[i].Content), `report_type = "post_json_discovery_review"`) {
			t.Fatalf("generated case %d missing expected POST v2 fields:\n%s", i, first.Cases[i].Content)
		}
	}
}

func TestGeneratePostJSONCasesRejections(t *testing.T) {
	const baseline = `{"filter":{"query":"sample","limit":10,"ratio":1.5,"active":true,"cursor":null},"tags":["alpha"]}`
	spec, inventory, answers, review, config, _ := buildPostJSONFixtureChain(t, "isolated_test", baseline)

	// Separate fixture chain with non-isolated_test environment class ("staging").
	stagingSpec, stagingInv, stagingAns, stagingRev, stagingCfg, _ := buildPostJSONFixtureChain(t, "staging", baseline)
	if _, err := GeneratePostJSONCases(t.Context(), stagingSpec, "openapi.json", stagingInv, stagingAns, stagingRev, stagingCfg); err == nil {
		t.Fatal("expected non-isolated_test environment_class to be rejected")
	}

	for _, tc := range []struct {
		name      string
		spec      []byte
		inventory []byte
		answers   []byte
		review    []byte
		config    []byte
	}{
		{
			name:      "v1 inventory rejected",
			spec:      spec,
			inventory: bytes.Replace(inventory, []byte(`"schema_version": 2`), []byte(`"schema_version": 1`), 1),
			answers:   answers,
			review:    review,
			config:    config,
		},
		{
			name:      "v1 review rejected",
			spec:      spec,
			inventory: inventory,
			answers:   answers,
			review:    bytes.Replace(review, []byte(`"schema_version": 2`), []byte(`"schema_version": 1`), 1),
			config:    config,
		},
		{
			name:      "edited review rejected",
			spec:      spec,
			inventory: inventory,
			answers:   answers,
			review:    bytes.Replace(review, []byte(`"/filter/query"`), []byte(`"/filter/other"`), 1),
			config:    config,
		},
		{
			name:      "baseline digest mismatch rejected",
			spec:      spec,
			inventory: inventory,
			answers:   bytes.Replace(answers, []byte(`"sample"`), []byte(`"tampered"`), 1),
			review:    review,
			config:    config,
		},
		{
			name:      "append mode rejected",
			spec:      spec,
			inventory: inventory,
			answers:   answers,
			review:    review,
			config:    bytes.Replace(config, []byte(`mode = "replace"`), []byte(`mode = "append"`), 1),
		},
		{
			name:      "mismatched target path rejected",
			spec:      spec,
			inventory: inventory,
			answers:   answers,
			review:    review,
			config:    bytes.Replace(config, []byte(`/items/search`), []byte(`/items/other`), 1),
		},
		{
			name:      "non-isolated_test config rejected",
			spec:      spec,
			inventory: inventory,
			answers:   answers,
			review:    review,
			config:    bytes.Replace(config, []byte(`environment_class = "isolated_test"`), []byte(`environment_class = "staging"`), 1),
		},
		{
			name:      "unconfirmed side effect rejected",
			spec:      spec,
			inventory: inventory,
			answers:   answers,
			review:    review,
			config:    bytes.Replace(config, []byte(`side_effect_confirmed = true`), []byte(`side_effect_confirmed = false`), 1),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := GeneratePostJSONCases(t.Context(), tc.spec, "openapi.json", tc.inventory, tc.answers, tc.review, tc.config); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}

	t.Run("top-level security change rejected even with regenerated inventory", func(t *testing.T) {
		securedSpec := bytes.Replace(
			spec,
			[]byte(`"paths": {`),
			[]byte(`"components": {"securitySchemes": {"apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}}, "security": [{"apiKey": []}], "paths": {`),
			1,
		)
		// Old inventory + old review rejected.
		if _, err := GeneratePostJSONCases(t.Context(), securedSpec, "openapi.json", inventory, answers, review, config); err == nil {
			t.Fatal("expected top-level security change to be rejected with old inventory")
		}
		// Regenerated inventory + old answers/review MUST ALSO be rejected because operation_definition_sha256 changed.
		freshInventory, _, err := BuildPostJSONInventoryContext(t.Context(), securedSpec, "openapi.json")
		if err != nil {
			t.Fatalf("BuildPostJSONInventoryContext(securedSpec): %v", err)
		}
		if _, err := GeneratePostJSONCases(t.Context(), securedSpec, "openapi.json", freshInventory, answers, review, config); err == nil {
			t.Fatal("expected top-level security change to be rejected even with regenerated inventory")
		}
	})

	t.Run("security scheme header name change rejected", func(t *testing.T) {
		securedSpecA := bytes.Replace(
			spec,
			[]byte(`"paths": {`),
			[]byte(`"components": {"securitySchemes": {"apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}}, "security": [{"apiKey": []}], "paths": {`),
			1,
		)
		invA, _, err := BuildPostJSONInventoryContext(t.Context(), securedSpecA, "openapi.json")
		if err != nil {
			t.Fatalf("BuildPostJSONInventoryContext(securedSpecA): %v", err)
		}
		var parsedInvA struct {
			Operations []struct {
				Candidates []struct {
					ID     string `json:"candidate_id"`
					Digest string `json:"operation_definition_sha256"`
				} `json:"review_candidates"`
			} `json:"operations"`
		}
		if err := json.Unmarshal(invA, &parsedInvA); err != nil {
			t.Fatal(err)
		}
		var digestA string
		for _, c := range parsedInvA.Operations[0].Candidates {
			if strings.Contains(string(answers), c.ID) {
				digestA = c.Digest
				break
			}
		}
		if digestA == "" {
			t.Fatal("candidate digest not found in invA")
		}
		var ansMap map[string]any
		if err := json.Unmarshal(answers, &ansMap); err != nil {
			t.Fatal(err)
		}
		ansMap["operation_definition_sha256"] = digestA
		ansA, err := json.Marshal(ansMap)
		if err != nil {
			t.Fatal(err)
		}
		revA, _, err := BuildPostJSONReviewContext(t.Context(), securedSpecA, "openapi.json", invA, ansA)
		if err != nil {
			t.Fatalf("BuildPostJSONReviewContext(securedSpecA): %v", err)
		}
		// Generation succeeds for securedSpecA.
		if _, err := GeneratePostJSONCases(t.Context(), securedSpecA, "openapi.json", invA, ansA, revA, config); err != nil {
			t.Fatalf("GeneratePostJSONCases(securedSpecA): %v", err)
		}
		// Change ONLY the API key header name in components.securitySchemes.
		securedSpecB := bytes.Replace(securedSpecA, []byte(`"X-API-Key"`), []byte(`"X-Rotated-Key"`), 1)
		if _, err := GeneratePostJSONCases(t.Context(), securedSpecB, "openapi.json", invA, ansA, revA, config); err == nil {
			t.Fatal("expected API key header name change to be rejected with old review")
		}
		invB, _, err := BuildPostJSONInventoryContext(t.Context(), securedSpecB, "openapi.json")
		if err != nil {
			t.Fatalf("BuildPostJSONInventoryContext(securedSpecB): %v", err)
		}
		if _, err := GeneratePostJSONCases(t.Context(), securedSpecB, "openapi.json", invB, ansA, revA, config); err == nil {
			t.Fatal("expected API key header name change to be rejected even with regenerated inventory")
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := GeneratePostJSONCases(ctx, spec, "openapi.json", inventory, answers, review, config); err == nil {
			t.Fatal("expected cancelled context error")
		}
	})
}

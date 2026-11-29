package acceptance

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	discoveryInventorySchema = "discovery-inventory-v2.schema.json"
	discoveryBundleSchema    = "discovery-draft-bundle-v2.schema.json"
	discoveryReviewSchema    = "discovery-draft-review-v2.schema.json"
)

func checkOfflineArtifactSchemas(t *testing.T, root, binary string) {
	schemas := compilePublishedSchemas(t, root, discoveryInventorySchema, discoveryBundleSchema, discoveryReviewSchema)
	cwd := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if got := runProduct(t, binary, cwd, args...); got.code != 0 || got.stderr != "" {
			t.Fatalf("%s: %+v", args[0], got)
		}
	}
	writeOfflineFixture(t, cwd, "empty.json", []byte(`{"openapi":"3.1.0","paths":{}}`))
	run("discover", "--spec", "empty.json", "--output", "empty-inventory.json")
	empty := readFixture(t, cwd, "empty-inventory.json")
	checkEmptyArtifact(t, schemas[discoveryInventorySchema], empty, "operations", "held")

	const spec = `{
		"openapi":"3.1.0",
		"paths":{
			"/a":{"get":{"parameters":[
				{"name":"q","in":"query","required":true,"schema":{"type":"string","example":"specimen"}},
				{"name":"page","in":"query","schema":{"type":"integer"}},
				{"name":"extra","in":"query","schema":{"type":"string"}},
				{"name":"Accept","in":"header","schema":{"type":"string"}}
			]}},
			"/b":{"get":{"parameters":[
				{"$ref":"#/components/parameters/optional","required":true},
				{"name":"disabled","in":"query","schema":false}
			]}}
		},
		"components":{"parameters":{"optional":{"name":"other","in":"query","schema":{"type":"string"}}}}
	}`
	writeOfflineFixture(t, cwd, "openapi.json", []byte(spec))
	run("discover", "--spec", "openapi.json", "--output", "inventory.json")
	inventory := readFixture(t, cwd, "inventory.json")
	validateArtifact(t, schemas[discoveryInventorySchema], inventory)
	var typed discovery.Inventory
	if err := json.Unmarshal(inventory, &typed); err != nil {
		t.Fatal(err)
	}
	var withDefinition, withoutDefinition bool
	for _, held := range typed.Held {
		withDefinition = withDefinition || held.Definition != nil
		withoutDefinition = withoutDefinition || held.Definition == nil
	}
	if !withDefinition || !withoutDefinition {
		t.Fatal("inventory did not emit both held definition forms")
	}
	var id string
	for _, op := range typed.Operations {
		for _, input := range op.Inputs {
			if op.Path == "/a" && input.Name == "q" {
				id = input.ID
			}
		}
	}
	if id == "" {
		t.Fatal("inventory did not emit selection ID")
	}

	writeOfflineFixture(t, cwd, "empty.toml", []byte("version = 1\napproved = []\n"))
	run("discover", "--spec", "openapi.json", "--selection", "empty.toml", "--drafts-dir", "empty-drafts")
	checkEmptyArtifact(t, schemas[discoveryBundleSchema], readFixture(t, cwd, "empty-drafts/drafts.json"), "operations")

	writeOfflineFixture(t, cwd, "selection.toml", fmt.Appendf(nil, "version = 1\napproved = [%q]\n", id))
	run("discover", "--spec", "openapi.json", "--selection", "selection.toml", "--drafts-dir", "drafts")
	bundle := readFixture(t, cwd, "drafts/drafts.json")
	validateArtifact(t, schemas[discoveryBundleSchema], bundle)

	writeOfflineFixture(t, cwd, "answers.json", []byte(`{
		"version":1,
		"expected_verdict":"not_detected",
		"parameters":{
			"q":{"pointer":"/paths/~1a/get/parameters/0/schema/example"},
			"page":{"value":7},
			"extra":{"omit":true}
		}
	}`))
	run("review-draft", "--spec", "openapi.json", "--draft", "drafts/drafts.json",
		"--input-id", id, "--answers", "answers.json", "--output", "review.json")
	review := readFixture(t, cwd, "review.json")
	validateArtifact(t, schemas[discoveryReviewSchema], review)

	for _, artifact := range []struct {
		name string
		data []byte
	}{
		{discoveryInventorySchema, inventory},
		{discoveryBundleSchema, bundle},
		{discoveryReviewSchema, review},
	} {
		t.Run(artifact.name, func(t *testing.T) {
			for _, mutation := range []struct {
				name string
				edit func(map[string]any)
			}{
				{"wrong-type", func(m map[string]any) { m["schema_version"] = "2" }},
				{"unsupported-schema", func(m map[string]any) { m["schema_version"] = 1 }},
				{"unsupported-generator", func(m map[string]any) { m["generator_version"] = 2 }},
				{"missing-provenance", func(m map[string]any) { delete(m, "spec_sha256") }},
				{"invalid-provenance", func(m map[string]any) { m["spec_sha256"] = "not-a-digest" }},
				{"unknown-field", func(m map[string]any) { m["unexpected"] = true }},
			} {
				t.Run(mutation.name, func(t *testing.T) {
					rejectArtifact(t, schemas[artifact.name], artifact.data, mutation.edit)
				})
			}
		})
	}
	rejectArtifact(t, schemas[discoveryInventorySchema], inventory, func(m map[string]any) {
		delete(firstObject(m, "operations"), "inputs")
	})
	rejectArtifact(t, schemas[discoveryBundleSchema], bundle, func(m map[string]any) {
		firstObject(firstObject(m, "operations"), "query_parameters")["required"] = "true"
	})
	rejectArtifact(t, schemas[discoveryReviewSchema], review, func(m map[string]any) {
		m["parameters"].(map[string]any)["extra"].(map[string]any)["value"] = "unexpected"
	})
	rejectArtifact(t, schemas[discoveryReviewSchema], review, func(m map[string]any) {
		m["parameters"] = map[string]any{}
	})
	rejectArtifact(t, schemas[discoveryReviewSchema], review, func(m map[string]any) {
		delete(m, "draft_bundle_sha256")
	})
}

func checkEmptyArtifact(t *testing.T, schema *jsonschema.Schema, data []byte, fields ...string) {
	t.Helper()
	object := validateArtifact(t, schema, data)
	for _, field := range fields {
		if items, ok := object[field].([]any); !ok || len(items) != 0 {
			t.Errorf("%s: expected empty %s array", schema.Location, field)
		}
	}
}

func firstObject(m map[string]any, key string) map[string]any {
	return m[key].([]any)[0].(map[string]any)
}

func validateArtifact(t *testing.T, schema *jsonschema.Schema, data []byte) map[string]any {
	t.Helper()
	object := fixtureObject(t, schema.Location, decodeSchemaJSON(t, schema.Location, data))
	if err := schema.Validate(object); err != nil {
		t.Fatal(err)
	}
	return object
}

func rejectArtifact(t *testing.T, schema *jsonschema.Schema, data []byte, edit func(map[string]any)) {
	t.Helper()
	object := fixtureObject(t, schema.Location, decodeSchemaJSON(t, schema.Location, data))
	edit(object)
	if err := schema.Validate(object); err == nil {
		t.Errorf("%s accepted a mutated artifact: %+v", schema.Location, object)
	}
}

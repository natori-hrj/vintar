package discovery

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func buildTestInventory(data []byte, source string) (Inventory, error) {
	ctx := context.Background()
	doc, err := ParseDocument(ctx, data, source)
	if err != nil {
		return Inventory{}, err
	}
	return doc.Inventory(ctx)
}

func TestInventoryValidatesWholeDocument(t *testing.T) {
	for name, data := range map[string]string{
		"lone surrogate":       `{"openapi":"3.0.0","paths":{},"x-note":"\ud800"}`,
		"lone surrogate key":   `{"openapi":"3.0.0","paths":{},"x-note":{"\ud800":true}}`,
		"invalid empty path":   `{"openapi":"3.0.0","paths":{"//notes":{}}}`,
		"unused node overflow": `{"openapi":"3.0.0","paths":{},"x-note":[` + strings.Repeat("0,", 8191) + `0]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if report, err := buildTestInventory([]byte(data), "openapi.json"); err == nil || report.ReportType != "" {
				t.Fatal("invalid document produced an inventory")
			}
		})
	}
}

func TestInventoryAcceptsFiniteDecimals(t *testing.T) {
	for format, data := range map[string][]byte{
		"json": []byte(`{"openapi":"3.0.0","paths":{},"x-note":[0.5,-0.0,1e-2]}`),
		"yaml": []byte("openapi: '3.0.0'\npaths: {}\nx-note: [0.5, -0.0, 1e-2]\n"),
	} {
		t.Run(format, func(t *testing.T) {
			report, err := buildTestInventory(data, "spec."+format)
			if err != nil || report.ReportType == "" || len(report.Operations) != 0 {
				t.Fatalf("valid decimals did not produce an empty inventory: %v", err)
			}
		})
	}
}

func TestInventoryReferencedPathItemHoldsSiblings(t *testing.T) {
	raw := []byte(`{
		"openapi": "3.1.0",
		"paths": {"/a": {"$ref": "#/components/pathItems/café", "summary": "info", "parameters": []}},
		"components": {"pathItems": {"café": {
			"future": {},
			"get": {"parameters": [{"in": "query", "name": "q", "schema": {"type": "string"}}]}
		}}}
	}`)
	report, err := buildTestInventory(raw, "spec.json")
	if err != nil || len(report.Operations) != 1 || len(report.Held) != 2 {
		t.Fatalf("unexpected inventory: %+v, %v", report, err)
	}
	item := report.Operations[0]
	if item.Source.Pointer != "/paths/~1a" || item.Definition.Pointer != "/components/pathItems/café/get" ||
		item.Compatible || item.CompatibilityStatus != "unverified" || item.CompatibilityBlocker == nil ||
		item.CompatibilityBlocker.Source.Pointer != "/paths/~1a/parameters" ||
		item.CompatibilityBlocker.Reason != referenceSiblingHold {
		t.Fatalf("operation lost provenance or compatibility blocker: %+v", item)
	}
	if report.Held[0].Source.Pointer != "/components/pathItems/café/future" ||
		report.Held[1].Source.Pointer != "/paths/~1a/parameters" {
		t.Fatalf("unexpected held declarations: %+v", report.Held)
	}
}

func TestInventoryValidatesPathItemsWithoutOperations(t *testing.T) {
	for _, raw := range []string{
		`{"openapi":"3.1.0","paths":{"/a":{"parameters":[{}]}}}`,
		`{"openapi":"3.1.0","paths":{"/a":{"$ref":"other.json#/paths/a"}}}`,
		`{"openapi":"3.1.0","paths":{"/a":{"$ref":"#/paths/~1a"}}}`,
	} {
		if report, err := buildTestInventory([]byte(raw), "spec.json"); err == nil || report.ReportType != "" {
			t.Fatalf("invalid path item produced an inventory: %s", raw)
		}
	}
	for _, raw := range []string{`{"openapi":"3.1.0"}`, `{"openapi":"3.0.01","paths":{}}`} {
		if report, err := buildTestInventory([]byte(raw), "spec.json"); err != nil || len(report.Operations) != 0 {
			t.Fatalf("valid empty inventory rejected: %s: %v", raw, err)
		}
	}
}

func TestInventoryHoldsReferencedBooleanParameterSchema(t *testing.T) {
	raw := []byte(`{
		"openapi": "3.1.0",
		"paths": {"/a": {"parameters": [{"$ref": "#/components/parameters/Q", "summary": "info"}], "get": {}}},
		"components": {
			"parameters": {"Q": {"in": "query", "name": "q", "required": true, "schema": {"$ref": "#/components/schemas/B"}}},
			"schemas": {"B": false}
		}
	}`)
	report, err := buildTestInventory(raw, "spec.json")
	if err != nil || len(report.Operations) != 1 || len(report.Held) != 1 {
		t.Fatalf("unexpected inventory: %+v, %v", report, err)
	}
	held := report.Held[0]
	if held.Source.Pointer != "/components/parameters/Q/schema" || held.Definition == nil ||
		held.Definition.Pointer != "/components/schemas/B" || held.Reason != booleanSchemaHold {
		t.Fatalf("unexpected schema provenance: %+v", held)
	}
	item := report.Operations[0]
	if item.Compatible || item.CompatibilityBlocker == nil || *item.CompatibilityBlocker != held {
		t.Fatalf("required boolean schema did not block compatibility: %+v", item)
	}
}

func TestInventoryBooleanSchemaHold(t *testing.T) {
	raw := []byte(`{"openapi":"3.1.0","paths":{"/fixture":{"post":{"requestBody":{"content":{"application/json":{"schema":false}}}}}}}`)
	report, err := buildTestInventory(raw, "spec.json")
	if err != nil {
		t.Fatal(err)
	}
	const pointer = "/paths/~1fixture/post/requestBody/content/application~1json/schema"
	for _, item := range report.Held {
		if item.Source.Pointer == pointer && item.Definition != nil && item.Definition.Pointer == pointer && item.Reason == booleanSchemaHold {
			return
		}
	}
	t.Fatal("missing released boolean-schema hold and its provenance")
}

func TestInventoryBoundsLocalReferenceChains(t *testing.T) {
	for _, hops := range []int{24, 25} {
		var doc strings.Builder
		doc.WriteString(`{"openapi":"3.1.0","paths":{"/a":{"$ref":"#/x-refs/0"}},"x-refs":[`)
		for i := 1; i < hops; i++ {
			fmt.Fprintf(&doc, `{"$ref":"#/x-refs/%d"},`, i)
		}
		doc.WriteString(`{"get":{}}]}`)
		report, err := buildTestInventory([]byte(doc.String()), "spec.json")
		if hops == 24 && (err != nil || len(report.Operations) != 1 ||
			report.Operations[0].Definition.Pointer != "/x-refs/23/get") {
			t.Fatalf("supported local reference chain: %+v, %v", report, err)
		}
		if hops == 25 && (err == nil || report.ReportType != "") {
			t.Fatalf("reference budget did not reject the whole document: %+v, %v", report, err)
		}
	}
}

func TestInventoryOperationRequiredSiblingBlocksSelection(t *testing.T) {
	const doc = `{
		"openapi":"3.1.0",
		"paths":{"/a":{"get":{"parameters":[
			{"$ref":"#/components/parameters/optional","required":true},
			{"in":"query","name":"plain","schema":{"type":"string"}}
		]}}},
		"components":{"parameters":{"optional":{"in":"query","name":"another","schema":{"type":"string"}}}}
	}`
	inventory, err := buildTestInventory([]byte(doc), "spec.json")
	if err != nil || len(inventory.Operations) != 1 {
		t.Fatalf("inventory: %+v, %v", inventory, err)
	}
	op := inventory.Operations[0]
	if op.Compatible || op.CompatibilityBlocker == nil || len(op.Inputs) != 2 ||
		inventory.Select([]string{op.Inputs[1].ID}) == nil {
		t.Fatalf("operation lost the required-sibling blocker: %+v", op)
	}
}

func TestInventoryChargesRepeatedBodySchemaWork(t *testing.T) {
	for _, count := range []int{4, 9} {
		var doc strings.Builder
		doc.WriteString(`{"openapi":"3.1.0","paths":{`)
		for i := range count {
			if i > 0 {
				doc.WriteByte(',')
			}
			fmt.Fprintf(&doc, `"/x%d":{"post":{"requestBody":{"$ref":"#/components/requestBodies/B"}}}`, i)
		}
		doc.WriteString(`},"components":{"requestBodies":{"B":{"content":{"application/json":{"schema":{"required":[`)
		for i := range 1024 {
			if i > 0 {
				doc.WriteByte(',')
			}
			fmt.Fprintf(&doc, `"p%d"`, i)
		}
		doc.WriteString(`]}}}}}}}`)
		inventory, err := buildTestInventory([]byte(doc.String()), "spec.json")
		if count == 4 && (err != nil || len(inventory.Operations) != count) {
			t.Fatalf("bounded expansion was rejected: %v", err)
		}
		if count == 9 && (err == nil || inventory.ReportType != "") {
			t.Fatalf("over-budget repeated expansion was accepted: %v", err)
		}
	}
}

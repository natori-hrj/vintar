package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
	"github.com/pelletier/go-toml/v2"
)

func TestGenerateGetQueryCasesEndToEndOffline(t *testing.T) {
	root := repoRoot(t)
	schemas := publishedSchemas(t, root)

	workspace := t.TempDir()
	wsRoot, err := os.OpenRoot(workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer wsRoot.Close()

	specBytes := readFixture(t, root, "tests/golden/generation/get-query/openapi.json")
	draftBytes := readFixture(t, root, "tests/golden/generation/get-query/draft-v2.json")
	answersBytes := readFixture(t, root, "tests/golden/generation/get-query/answers-v1.json")
	reviewBytes := readFixture(t, root, "tests/golden/generation/get-query/review-v2.json")
	configBytes := bytes.Replace(
		readFixture(t, root, "tests/golden/generation/get-query/config-v1.toml"),
		[]byte(`profile = "acceptance-v1"`),
		[]byte(`profile = "postgresql.string-quoted.v1"`),
		1,
	)

	for name, data := range map[string][]byte{
		"openapi.json":    specBytes,
		"draft-v2.json":   draftBytes,
		"answers-v1.json": answersBytes,
		"review-v2.json":  reviewBytes,
		"config-v1.toml":  configBytes,
	} {
		if err := os.WriteFile(filepath.Join(workspace, name), data, 0o600); err != nil {
			t.Fatalf("write workspace %s: %v", name, err)
		}
	}

	// Read all inputs safely through localfs bounded readers.
	specIn, err := localfs.ReadFile(t.Context(), wsRoot, "openapi.json", discovery.MaxDocumentBytes)
	if err != nil {
		t.Fatal(err)
	}
	draftIn, err := localfs.ReadFile(t.Context(), wsRoot, "draft-v2.json", discovery.MaxArtifactBytes)
	if err != nil {
		t.Fatal(err)
	}
	answersIn, err := localfs.ReadFile(t.Context(), wsRoot, "answers-v1.json", discovery.MaxArtifactBytes)
	if err != nil {
		t.Fatal(err)
	}
	reviewIn, err := localfs.ReadFile(t.Context(), wsRoot, "review-v2.json", discovery.MaxArtifactBytes)
	if err != nil {
		t.Fatal(err)
	}
	configIn, err := localfs.ReadFile(t.Context(), wsRoot, "config-v1.toml", casefile.MaxCaseBytes)
	if err != nil {
		t.Fatal(err)
	}

	doc, err := discovery.ParseDocument(t.Context(), specIn.Data, specIn.Label)
	if err != nil {
		t.Fatalf("ParseDocument: %v", err)
	}
	generated, err := doc.GenerateGetQueryCases(t.Context(), draftIn.Data, answersIn.Data, reviewIn.Data, configIn.Data)
	if err != nil {
		t.Fatalf("GenerateGetQueryCases: %v", err)
	}
	if len(generated.Cases) != 3 {
		t.Fatalf("generated %d cases; want 3", len(generated.Cases))
	}

	artifacts := make([]localfs.Artifact, 0, len(generated.Cases)+1)
	artifacts = append(artifacts, localfs.Artifact{Name: generated.ManifestFile, Data: generated.Manifest})
	wantIDs := make([]string, 0, len(generated.Cases))
	for _, c := range generated.Cases {
		artifacts = append(artifacts, localfs.Artifact{Name: c.File, Data: c.Content})
		wantIDs = append(wantIDs, c.ID)
	}

	// Publish atomically, then verify reuse and non-overwrite.
	if err := localfs.PublishDirOrReuse(t.Context(), wsRoot, "generated/items-q", artifacts); err != nil {
		t.Fatalf("PublishDirOrReuse: %v", err)
	}
	if err := localfs.PublishDirOrReuse(t.Context(), wsRoot, "generated/items-q", artifacts); err != nil {
		t.Fatalf("PublishDirOrReuse(reuse): %v", err)
	}
	different := append([]localfs.Artifact(nil), artifacts...)
	different[0] = localfs.Artifact{Name: generated.ManifestFile, Data: []byte("{}\n")}
	if err := localfs.PublishDirOrReuse(t.Context(), wsRoot, "generated/items-q", different); !errors.Is(err, os.ErrExist) {
		t.Fatalf("PublishDirOrReuse(different) err = %v; want os.ErrExist", err)
	}

	// Load the published directory directly with casefile.LoadBatch (the exact
	// entry point used by vintar sqli verify) and validate every case against
	// both casefile.Parse and the published Case Schema v2 JSON Schema.
	batch, err := casefile.LoadBatch(t.Context(), wsRoot, "generated/items-q", 48)
	if err != nil {
		t.Fatalf("casefile.LoadBatch: %v", err)
	}
	gotIDs := make([]string, 0, len(batch))
	for _, c := range batch {
		gotIDs = append(gotIDs, c.ID)
		if c.Version != casefile.Version2 || c.Request.Method != casefile.GET ||
			c.IdentityID == nil || *c.IdentityID != "reviewed-user" ||
			c.Approval == nil || c.Approval.Path != "/items" || c.Approval.EnvironmentClass != "isolated_test" {
			t.Fatalf("unexpected loaded v2 case: %+v", c)
		}
	}
	slices.Sort(wantIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("loaded batch IDs = %v; want %v", gotIDs, wantIDs)
	}

	for _, c := range generated.Cases {
		var docMap map[string]any
		if err := toml.Unmarshal(c.Content, &docMap); err != nil {
			t.Fatalf("decode TOML %s: %v", c.File, err)
		}
		preserveTOMLFloatKinds(docMap)
		jsonBytes, err := json.Marshal(docMap)
		if err != nil {
			t.Fatalf("marshal JSON %s: %v", c.File, err)
		}
		if err := schemas[caseSchema].Validate(decodeSchemaJSON(t, c.File, jsonBytes)); err != nil {
			t.Fatalf("v2 JSON Schema rejected %s: %v", c.File, err)
		}
	}
}

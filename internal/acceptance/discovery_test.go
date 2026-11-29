package acceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/discovery"
)

func checkProductDiscovery(t *testing.T, root, binary string) {
	t.Helper()
	cwd := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(cwd, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("openapi.json", string(readFixture(t, root, "tests/fixtures/discovery/openapi30.json")))
	write("openapi.yaml", string(readFixture(t, root, "tests/fixtures/discovery/openapi30.yaml")))
	write("review.toml", "version = 1\napproved = [\"input-24a9c3cf0c3d01709121ac0d09079903\"]\n")
	invocation := runProduct(t, binary, cwd, "discover", "--spec", "openapi.json", "--output", "report.json", "--selection", "review.toml")
	if invocation.code != 0 || invocation.stderr != "" {
		t.Fatalf("inventory: %+v", invocation)
	}
	jsonReport := readFixture(t, cwd, "report.json")
	checkInventoryProvenance(t, jsonReport, readFixture(t, cwd, "openapi.json"))

	write("report.json", "existing inventory")
	rejected := runProduct(t, binary, cwd, "discover", "--spec", "openapi.json", "--output", "report.json")
	if rejected.code != 2 || rejected.stdout != "" || string(readFixture(t, cwd, "report.json")) != "existing inventory" {
		t.Fatalf("existing inventory was not preserved: %+v", rejected)
	}

	yaml := runProduct(t, binary, cwd, "discover", "--spec", "openapi.yaml", "--output", "yaml.json", "--selection", "review.toml")
	if yaml.code != 0 || yaml.stderr != "" {
		t.Fatalf("YAML inventory: %+v", yaml)
	}

	yamlReport := readFixture(t, cwd, "yaml.json")
	yamlDigest := checkInventoryProvenance(t, yamlReport, readFixture(t, cwd, "openapi.yaml"))
	jsonDigest := fmt.Sprintf("%x", sha256.Sum256(readFixture(t, cwd, "openapi.json")))
	yamlReport = bytes.ReplaceAll(yamlReport, []byte(`"openapi.yaml"`), []byte(`"openapi.json"`))
	yamlReport = bytes.ReplaceAll(yamlReport, []byte(yamlDigest), []byte(jsonDigest))
	equivalentJSON(t, yamlReport, jsonReport)

	draftArgs := []string{"discover", "--spec", "openapi.json", "--selection", "review.toml", "--drafts-dir", "drafts"}
	got := runProduct(t, binary, cwd, draftArgs...)
	if got.code != 0 || got.stderr != "" {
		t.Fatalf("drafts: %+v", got)
	}
	equivalentJSON(t, []byte(got.stdout), []byte(`{"report_type":"discovery_draft_summary","schema_version":2,"file":"drafts.json","selected":1}`))
	bundlePath := filepath.Join("drafts", "drafts.json")
	bundle := readFixture(t, cwd, bundlePath)
	var drafts discovery.DraftBundle
	if err := json.Unmarshal(bundle, &drafts); err != nil || drafts.ReportType != "discovery_draft_bundle" ||
		drafts.SchemaVersion != 2 || drafts.Generator != 1 || drafts.SpecSHA256 != jsonDigest ||
		drafts.Source != "openapi.json" || len(drafts.Operations) != 1 ||
		len(drafts.Operations[0].Parameters) == 0 {
		t.Fatalf("unexpected draft bundle: %+v, %v", drafts, err)
	}
	repeated := runProduct(t, binary, cwd, draftArgs...)
	if repeated.code != 2 || repeated.stdout != "" {
		t.Fatalf("existing identical drafts were not refused: %+v", repeated)
	}
	if !bytes.Equal(bundle, readFixture(t, cwd, bundlePath)) {
		t.Fatal("bundle was changed by a rejected publication")
	}
	repeatArgs := append([]string(nil), draftArgs...)
	repeatArgs[len(repeatArgs)-1] = "repeat"
	if repeat := runProduct(t, binary, cwd, repeatArgs...); repeat != got ||
		!bytes.Equal(bundle, readFixture(t, cwd, "repeat/drafts.json")) {
		t.Fatalf("bundle was not deterministic: %+v", repeat)
	}
	if entries, err := os.ReadDir(filepath.Join(cwd, "drafts")); err != nil || len(entries) != 1 {
		t.Fatalf("bundle publication left extra files: %v, %v", entries, err)
	}
	write(bundlePath, "existing")
	if got := runProduct(t, binary, cwd, draftArgs...); got.code != 2 || got.stdout != "" ||
		string(readFixture(t, cwd, bundlePath)) != "existing" {
		t.Fatalf("different artifact was not safely refused: %+v", got)
	}
	if err := os.Link(filepath.Join(cwd, "openapi.json"), filepath.Join(cwd, "alias.json")); err != nil {
		t.Fatal(err)
	}
	alias := runProduct(t, binary, cwd, "discover", "--spec", "openapi.json", "--output", "alias.json")
	if alias.code != 2 || alias.stdout != "" {
		t.Fatalf("input alias was not refused: %+v", alias)
	}
	if err := os.Remove(filepath.Join(cwd, "alias.json")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("openapi.json", filepath.Join(cwd, "linked.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("review.toml", filepath.Join(cwd, "linked.toml")); err != nil {
			t.Fatal(err)
		}
		for _, extra := range [][]string{{"--spec", "linked.json"}, {"--spec", "openapi.json", "--selection", "linked.toml"}} {
			got := runProduct(t, binary, cwd, append([]string{"discover", "--output", "linked-output.json"}, extra...)...)
			if _, err := os.Lstat(filepath.Join(cwd, "linked-output.json")); !os.IsNotExist(err) || got.code != 2 || got.stdout != "" {
				t.Fatalf("linked input published output or did not fail: %+v", got)
			}
		}
	}
}

func checkInventoryProvenance(t *testing.T, report, spec []byte) string {
	t.Helper()
	var inv discovery.Inventory
	if err := json.Unmarshal(report, &inv); err != nil || inv.ReportType != "discovery_inventory" ||
		inv.SchemaVersion != 2 || inv.Generator != 1 || inv.SpecSHA256 != fmt.Sprintf("%x", sha256.Sum256(spec)) ||
		len(inv.Operations) == 0 {
		t.Fatalf("unexpected inventory: %+v, %v", inv, err)
	}
	return inv.SpecSHA256
}

func checkDiscoveryLimits(t *testing.T, binary string) {
	var manyPaths, largeReport strings.Builder
	manyPaths.WriteString(`{"openapi":"3.1.0","paths":{`)
	for i := range 513 {
		if i > 0 {
			manyPaths.WriteByte(',')
		}
		fmt.Fprintf(&manyPaths, `"/x%d":{"get":{}}`, i)
	}
	manyPaths.WriteString(`}}`)
	largeReport.WriteString(`{"openapi":"3.1.0","paths":{"/a":{"get":{"parameters":[`)
	for i := range 1200 {
		if i > 0 {
			largeReport.WriteByte(',')
		}
		fmt.Fprintf(&largeReport, `{"name":"%s%d","in":"query","schema":{"type":"string"}}`, strings.Repeat("<", 160), i)
	}
	largeReport.WriteString(`]}}}}`)
	for _, tc := range []struct{ name, file, spec, reason string }{
		{"bytes", "spec.json", strings.Repeat(" ", 1<<20) + `{}`, "invalid OpenAPI spec"},
		{"depth", "spec.json", `{"openapi":"3.1.0","paths":{},"x-note":` + strings.Repeat("[", 49) + `0` + strings.Repeat("]", 49) + `}`, "invalid OpenAPI spec"},
		{"duplicate", "spec.yaml", "openapi: 3.1.0\npaths: {}\npaths: {private-marker: {}}\n", "invalid OpenAPI spec"},
		{"external reference", "spec.json", `{"openapi":"3.1.0","paths":{"/a":{"$ref":"https://private-marker.invalid/schema"}}}`, "invalid OpenAPI spec"},
		{"work", "spec.json", manyPaths.String(), "invalid OpenAPI spec"},
		{"encoded output", "spec.json", largeReport.String(), "artifact exceeds 1 MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			writeOfflineFixture(t, cwd, tc.file, []byte(tc.spec))
			got := runProduct(t, binary, cwd, "discover", "--spec", tc.file, "--output", "out.json")
			if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, tc.reason) ||
				strings.Contains(got.stderr, "private-marker") {
				t.Fatalf("invalid or over-budget discovery was not refused safely: %+v", got)
			}
			if _, err := os.Lstat(filepath.Join(cwd, "out.json")); !os.IsNotExist(err) {
				t.Fatalf("fixture produced an artifact: %v", err)
			}
		})
	}
}

func equivalentJSON(t *testing.T, got, expected []byte) {
	t.Helper()
	var a, b any
	if json.Unmarshal(got, &a) != nil || json.Unmarshal(expected, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("JSON differs:\n got: %s\nwant: %s", got, expected)
	}
}

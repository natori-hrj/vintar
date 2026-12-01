package acceptance

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/pelletier/go-toml/v2"
)

func checkSQLIGenerateCLI(t *testing.T, root, binary string) {
	schemas := publishedSchemas(t, root)
	cwd := t.TempDir()

	// Copy the replayable golden chain from PR #117 and select a real versioned profile.
	if err := os.Mkdir(filepath.Join(cwd, "drafts"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeOfflineFixture(t, cwd, "openapi.json", readFixture(t, root, "tests/golden/generation/get-query/openapi.json"))
	writeOfflineFixture(t, cwd, "drafts/drafts.json", readFixture(t, root, "tests/golden/generation/get-query/draft-v2.json"))
	writeOfflineFixture(t, cwd, "answers.json", readFixture(t, root, "tests/golden/generation/get-query/answers-v1.json"))
	writeOfflineFixture(t, cwd, "review.json", readFixture(t, root, "tests/golden/generation/get-query/review-v2.json"))
	configBytes := bytes.Replace(
		readFixture(t, root, "tests/golden/generation/get-query/config-v1.toml"),
		[]byte(`profile = "acceptance-v1"`),
		[]byte(`profile = "postgresql.string-quoted.v1"`),
		1,
	)
	writeOfflineFixture(t, cwd, "config.toml", configBytes)

	args := []string{
		"sqli", "generate",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--answers", "answers.json",
		"--review", "review.json",
		"--config", "config.toml",
		"--output-dir", "cases/items-q",
	}

	// Poison active runtime-policy and target env vars to prove generation
	// performs no runtime-policy loading, credential resolution, or network I/O.
	env := []string{
		"VINTAR_TARGET_ORIGIN=https://unreachable.invalid",
		"VINTAR_RUNTIME_POLICY_FILE=missing-runtime-policy.json",
		"VINTAR_RUNTIME_POLICY_JSON={invalid",
	}
	got := runProductWithEnv(t, binary, cwd, env, args...)
	if got.code != 0 || got.stderr != "" {
		t.Fatalf("sqli generate failed: %+v", got)
	}
	wantGoldenSummary := string(readFixture(t, root, "internal/acceptance/testdata/sqli-generate-summary-v1.json"))
	if got.stdout != wantGoldenSummary {
		t.Fatalf("stdout summary differs from golden:\ngot:  %s\nwant: %s", got.stdout, wantGoldenSummary)
	}

	var summary struct {
		SchemaVersion int    `json:"schema_version"`
		ReportType    string `json:"report_type"`
		InputID       string `json:"input_id"`
		Profile       string `json:"profile"`
		ReviewSHA256  string `json:"review_sha256"`
		ManifestFile  string `json:"manifest_file"`
		CaseCount     int    `json:"case_count"`
		TotalRequests int64  `json:"total_requests"`
		Cases         []struct {
			ID          string `json:"id"`
			Type        string `json:"type"`
			File        string `json:"file"`
			SHA256      string `json:"sha256"`
			MaxRequests int64  `json:"max_requests"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &summary); err != nil {
		t.Fatalf("unmarshal stdout summary: %v\nstdout=%q", err, got.stdout)
	}
	if summary.SchemaVersion != 1 || summary.ReportType != "sqli_case_generation_summary" ||
		summary.InputID != "input-69993aca1ad6d5b598f82a033468958d" ||
		summary.Profile != "postgresql.string-quoted.v1" ||
		summary.ManifestFile != "manifest-v1.json" ||
		summary.CaseCount != 3 || summary.TotalRequests != 19 || len(summary.Cases) != 3 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if summary.Cases[0].Type != "sqli.boolean" || summary.Cases[1].Type != "sqli.error" || summary.Cases[2].Type != "sqli.time" {
		t.Fatalf("unexpected case order: %+v", summary.Cases)
	}

	// Verify the published directory loads via casefile.LoadBatch and passes JSON Schema v2.
	wsRoot, err := os.OpenRoot(cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer wsRoot.Close()

	batch, err := casefile.LoadBatch(t.Context(), wsRoot, "cases/items-q", 48)
	if err != nil {
		t.Fatalf("casefile.LoadBatch: %v", err)
	}
	wantIDs := []string{summary.Cases[0].ID, summary.Cases[1].ID, summary.Cases[2].ID}
	slices.Sort(wantIDs)
	gotIDs := make([]string, 0, len(batch))
	for _, c := range batch {
		gotIDs = append(gotIDs, c.ID)
	}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("loaded batch IDs = %v; want %v", gotIDs, wantIDs)
	}

	manifestBytes := readFixture(t, cwd, "cases/items-q/manifest-v1.json")
	for _, c := range summary.Cases {
		content := readFixture(t, cwd, "cases/items-q/"+c.File)
		var docMap map[string]any
		if err := toml.Unmarshal(content, &docMap); err != nil {
			t.Fatalf("decode TOML %s: %v", c.File, err)
		}
		preserveTOMLFloatKinds(docMap)
		jsonBytes, err := json.Marshal(docMap)
		if err != nil {
			t.Fatalf("marshal JSON %s: %v", c.File, err)
		}
		if err := schemas[caseSchema].Validate(decodeSchemaJSON(t, c.File, jsonBytes)); err != nil {
			t.Fatalf("Case Schema v2 rejected %s: %v", c.File, err)
		}
	}

	// Identical publication is reused cleanly with identical stdout summary.
	repeat := runProduct(t, binary, cwd, args...)
	if repeat.code != 0 || repeat.stderr != "" || repeat.stdout != got.stdout {
		t.Fatalf("identical reuse failed: %+v", repeat)
	}
	if !bytes.Equal(readFixture(t, cwd, "cases/items-q/manifest-v1.json"), manifestBytes) {
		t.Fatal("identical reuse modified manifest bytes")
	}

	// Different existing directory is never overwritten.
	otherConfig := bytes.Replace(configBytes, []byte(`profile = "postgresql.string-quoted.v1"`), []byte(`profile = "mysql.string-quoted.v1"`), 1)
	writeOfflineFixture(t, cwd, "other-config.toml", otherConfig)
	conflictArgs := append([]string(nil), args...)
	conflictArgs[len(conflictArgs)-3] = "other-config.toml"
	conflict := runProduct(t, binary, cwd, conflictArgs...)
	if conflict.code != 2 || conflict.stdout != "" || !strings.Contains(conflict.stderr, "already exists with different content") {
		t.Fatalf("different output directory was not refused: %+v", conflict)
	}
	if !bytes.Equal(readFixture(t, cwd, "cases/items-q/manifest-v1.json"), manifestBytes) {
		t.Fatal("refused generation modified existing output directory")
	}

	// Existing empty directory is never overwritten.
	if err := os.Mkdir(filepath.Join(cwd, "empty-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	emptyArgs := append([]string(nil), args...)
	emptyArgs[len(emptyArgs)-1] = "empty-dir"
	emptyConflict := runProduct(t, binary, cwd, emptyArgs...)
	if emptyConflict.code != 2 || emptyConflict.stdout != "" || !strings.Contains(emptyConflict.stderr, "already exists with different content") {
		t.Fatalf("existing empty directory was not refused: %+v", emptyConflict)
	}
	if entries, err := os.ReadDir(filepath.Join(cwd, "empty-dir")); err != nil || len(entries) != 0 {
		t.Fatalf("existing empty directory was modified: %v, %v", entries, err)
	}

	// Concurrent publication of two distinct configs to the same output-dir:
	// exactly one wins cleanly and the loser fails with exit 2 and no leftover staging dirs.
	t.Run("concurrent-output-dir", func(t *testing.T) {
		firstArgs := append([]string(nil), args...)
		firstArgs[len(firstArgs)-1] = "race/shared"
		secondArgs := append([]string(nil), conflictArgs...)
		secondArgs[len(secondArgs)-1] = "race/shared"
		start := make(chan struct{})
		var wg sync.WaitGroup
		var results [2]invocation
		for idx, cmdArgs := range [][]string{firstArgs, secondArgs} {
			wg.Go(func() {
				<-start
				results[idx] = runProduct(t, binary, cwd, cmdArgs...)
			})
		}
		close(start)
		wg.Wait()

		winners := 0
		for _, res := range results {
			switch res.code {
			case 0:
				winners++
			case 2:
				if res.stdout != "" {
					t.Fatalf("loser emitted stdout: %+v", res)
				}
			default:
				t.Fatalf("unexpected concurrent exit: %+v", res)
			}
		}
		if winners != 1 {
			t.Fatalf("expected exactly one winner, got %+v", results)
		}
		entries, err := os.ReadDir(filepath.Join(cwd, "race"))
		if err != nil || len(entries) != 1 || entries[0].Name() != "shared" {
			t.Fatalf("concurrent publication left staging artifacts: %v, %v", entries, err)
		}
	})

	// Unsafe workspace paths and symlinks fail closed without writing or leaking workspace paths.
	for _, badOut := range []string{"../outside-cases", filepath.Join(cwd, "abs-cases"), "cases/../escape", "."} {
		badArgs := append([]string(nil), args...)
		badArgs[len(badArgs)-1] = badOut
		res := runProduct(t, binary, cwd, badArgs...)
		if res.code != 2 || res.stdout != "" || !strings.HasPrefix(res.stderr, "Error: ") || strings.Contains(res.stderr, cwd) {
			t.Fatalf("unsafe --output-dir %q was not safely refused: %+v", badOut, res)
		}
	}
	if runtime.GOOS != "windows" {
		target := filepath.Join(cwd, "link-target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(cwd, "cases-link")); err != nil {
			t.Fatal(err)
		}
		linkArgs := append([]string(nil), args...)
		linkArgs[len(linkArgs)-1] = "cases-link"
		res := runProduct(t, binary, cwd, linkArgs...)
		if res.code != 2 || res.stdout != "" || !strings.Contains(res.stderr, "Cannot safely publish or reuse the output directory.") {
			t.Fatalf("symlink --output-dir was not refused: %+v", res)
		}
		if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
			t.Fatalf("symlink target was modified: %v, %v", entries, err)
		}
	}
}

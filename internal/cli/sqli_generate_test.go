package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/discovery"
)

func setupSQLIGenerateWorkspace(t *testing.T) (string, string) {
	t.Helper()
	ws := t.TempDir()
	const spec = `{"openapi":"3.1.0","info":{"title":"cli-gen","version":"1"},"paths":{"/items":{"get":{"parameters":[{"name":"q","in":"query","required":true,"schema":{"type":"string"}},{"name":"tag","in":"query","required":false,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK"}}}}}}`
	doc, err := discovery.ParseDocument(t.Context(), []byte(spec), "openapi.json")
	if err != nil {
		t.Fatalf("ParseDocument: %v", err)
	}
	inv, err := doc.Inventory(t.Context())
	if err != nil {
		t.Fatalf("Inventory: %v", err)
	}
	var inputID string
	for _, in := range inv.Operations[0].Inputs {
		if in.Name == "q" {
			inputID = in.ID
			break
		}
	}
	if inputID == "" {
		t.Fatal("missing query input q")
	}
	if err := inv.Select([]string{inputID}); err != nil {
		t.Fatalf("Select: %v", err)
	}
	draft, err := discovery.MarshalArtifact(inv.DraftBundle())
	if err != nil {
		t.Fatalf("MarshalArtifact: %v", err)
	}
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"sample"},"tag":{"value":"café"}}}`
	review, err := doc.ReviewDraft(t.Context(), draft, inputID, []byte(answers))
	if err != nil {
		t.Fatalf("ReviewDraft: %v", err)
	}

	write := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("openapi.json", []byte(spec))
	write("drafts/drafts.json", draft)
	write("answers.json", []byte(answers))
	write("review.json", review)
	write("generation.toml", makeCLIGenConfig(inputID, "postgresql.string-quoted.v1", `["sqli.boolean", "sqli.error", "sqli.time"]`))
	return ws, inputID
}

func makeCLIGenConfig(inputID, profile, checks string) []byte {
	return []byte(`config_version = 1
input_id = "` + inputID + `"
identity_id = "reviewed-user"
environment_class = "isolated_test"
profile = "` + profile + `"
checks = ` + checks + `

[target]
url = "http://127.0.0.1:8080/items"
allowed_origin = "http://127.0.0.1:8080"

[injection]
mode = "replace"

[review]
side_effect = "no_side_effect"
side_effect_confirmed = true
synthetic_non_secret_values_confirmed = true
`)
}

func TestRunSQLIGenerateSummaryAndChecks(t *testing.T) {
	ws, inputID := setupSQLIGenerateWorkspace(t)
	t.Chdir(ws)

	// Invalid active runtime-policy and target env vars must be ignored by offline generation.
	t.Setenv("VINTAR_TARGET_ORIGIN", "https://not-loopback.invalid")
	t.Setenv("VINTAR_RUNTIME_POLICY_FILE", "does-not-exist-policy.json")
	t.Setenv("VINTAR_RUNTIME_POLICY_JSON", "{invalid")

	args := []string{
		"sqli", "generate",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--answers", "answers.json",
		"--review", "review.json",
		"--config", "generation.toml",
		"--output-dir", "cases/all",
	}

	var out, stderr bytes.Buffer
	if code := Run(t.Context(), args, &out, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}

	// Stdout must be one compact JSON line ending in LF.
	raw := out.String()
	if !strings.HasSuffix(raw, "\n") || strings.Count(raw, "\n") != 1 {
		t.Fatalf("expected single-line JSON summary on stdout, got %q", raw)
	}
	var summary sqliGenerateSummary
	if err := json.Unmarshal([]byte(raw), &summary); err != nil {
		t.Fatalf("unmarshal stdout summary: %v\n%s", err, raw)
	}
	if summary.SchemaVersion != 1 || summary.ReportType != "sqli_case_generation_summary" ||
		summary.InputID != inputID || summary.Profile != "postgresql.string-quoted.v1" ||
		summary.ManifestFile != "manifest-v1.json" || summary.CaseCount != 3 || summary.TotalRequests != 19 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	wantTypes := []string{"sqli.boolean", "sqli.error", "sqli.time"}
	wantBudgets := []int64{6, 4, 9}
	for i, c := range summary.Cases {
		if c.Type != wantTypes[i] || c.MaxRequests != wantBudgets[i] {
			t.Fatalf("case[%d] = %+v; want type=%s budget=%d", i, c, wantTypes[i], wantBudgets[i])
		}
		data, err := os.ReadFile(filepath.Join(ws, "cases", "all", c.File))
		if err != nil {
			t.Fatalf("read generated %s: %v", c.File, err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != c.SHA256 {
			t.Fatalf("case %s sha256 = %s; summary = %s", c.File, got, c.SHA256)
		}
		parsed, err := casefile.Parse(data)
		if err != nil || parsed.Version != casefile.Version2 || parsed.ID != c.ID {
			t.Fatalf("casefile.Parse(%s): %+v, %v", c.File, parsed, err)
		}
	}

	// Re-running against the identical directory reuses it and emits byte-identical stdout.
	var repeatOut, repeatErr bytes.Buffer
	if code := Run(t.Context(), args, &repeatOut, &repeatErr); code != 0 || repeatErr.Len() != 0 {
		t.Fatalf("reuse exit=%d stderr=%q", code, repeatErr.String())
	}
	if repeatOut.String() != raw {
		t.Fatalf("summary was not deterministic:\nfirst:  %s\nsecond: %s", raw, repeatOut.String())
	}

	// Explicit single-check selection for Boolean, Error, and Time individually.
	for _, tc := range []struct {
		name   string
		check  string
		budget int64
	}{
		{"boolean-only", "sqli.boolean", 6},
		{"error-only", "sqli.error", 4},
		{"time-only", "sqli.time", 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgName := tc.name + ".toml"
			if err := os.WriteFile(filepath.Join(ws, cfgName), makeCLIGenConfig(inputID, "mysql.string-quoted.v1", `["`+tc.check+`"]`), 0o600); err != nil {
				t.Fatal(err)
			}
			var singleOut, singleErr bytes.Buffer
			code := Run(t.Context(), []string{
				"sqli", "generate",
				"--spec", "openapi.json",
				"--draft", "drafts/drafts.json",
				"--answers", "answers.json",
				"--review", "review.json",
				"--config", cfgName,
				"--output-dir", "cases/" + tc.name,
			}, &singleOut, &singleErr)
			if code != 0 || singleErr.Len() != 0 {
				t.Fatalf("exit=%d stderr=%q", code, singleErr.String())
			}
			var got sqliGenerateSummary
			if err := json.Unmarshal(singleOut.Bytes(), &got); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got.CaseCount != 1 || got.TotalRequests != tc.budget || len(got.Cases) != 1 || got.Cases[0].Type != tc.check {
				t.Fatalf("unexpected single-check summary: %+v", got)
			}
		})
	}
}

func TestRunSQLIGenerateFailuresAndBoundaries(t *testing.T) {
	ws, inputID := setupSQLIGenerateWorkspace(t)
	t.Chdir(ws)

	const sentinel = "DIAGNOSTIC-SENTINEL-VALUE"

	// Existing empty directory must not be overwritten.
	if err := os.Mkdir(filepath.Join(ws, "existing-empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	code := Run(t.Context(), []string{
		"sqli", "generate",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--answers", "answers.json",
		"--review", "review.json",
		"--config", "generation.toml",
		"--output-dir", "existing-empty",
	}, &out, &stderr)
	if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), "Error: operation: Output directory already exists with different content.") {
		t.Fatalf("empty dir overwrite check: code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
	if entries, err := os.ReadDir(filepath.Join(ws, "existing-empty")); err != nil || len(entries) != 0 {
		t.Fatalf("existing empty dir was modified: %v, %v", entries, err)
	}

	// Input/output overlap (output-dir contains an input file).
	out.Reset()
	stderr.Reset()
	code = Run(t.Context(), []string{
		"sqli", "generate",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--answers", "answers.json",
		"--review", "review.json",
		"--config", "generation.toml",
		"--output-dir", "drafts",
	}, &out, &stderr)
	if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), "Error: input: Output directory must be separate") {
		t.Fatalf("input/output overlap check: code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}

	// Rejected config with sentinel must not leak sentinel or create output dir.
	badCfg := makeCLIGenConfig(inputID, sentinel+".string-quoted.v1", `["sqli.boolean"]`)
	if err := os.WriteFile(filepath.Join(ws, "bad.toml"), badCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	code = Run(t.Context(), []string{
		"sqli", "generate",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--answers", "answers.json",
		"--review", "review.json",
		"--config", "bad.toml",
		"--output-dir", "should-not-exist",
	}, &out, &stderr)
	if code != 2 || out.Len() != 0 || !strings.HasPrefix(stderr.String(), "Error: input: ") || strings.Contains(stderr.String(), sentinel) {
		t.Fatalf("bad config check: code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
	if _, err := os.Lstat(filepath.Join(ws, "should-not-exist")); !os.IsNotExist(err) {
		t.Fatalf("failed generation created output dir: %v", err)
	}

	// Cancelled context returns exit 130 without creating output.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out.Reset()
	stderr.Reset()
	code = Run(ctx, []string{
		"sqli", "generate",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--answers", "answers.json",
		"--review", "review.json",
		"--config", "generation.toml",
		"--output-dir", "cancelled-out",
	}, &out, &stderr)
	if code != 130 || out.Len() != 0 || !strings.HasPrefix(stderr.String(), "Error: interrupted: ") {
		t.Fatalf("cancelled check: code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
	if _, err := os.Lstat(filepath.Join(ws, "cancelled-out")); !os.IsNotExist(err) {
		t.Fatalf("cancelled generation created output dir: %v", err)
	}

	// Symlink output directory is rejected with operation error and target untouched.
	if runtime.GOOS != "windows" {
		target := filepath.Join(ws, "real-target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(ws, "link-out")); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		stderr.Reset()
		code = Run(t.Context(), []string{
			"sqli", "generate",
			"--spec", "openapi.json",
			"--draft", "drafts/drafts.json",
			"--answers", "answers.json",
			"--review", "review.json",
			"--config", "generation.toml",
			"--output-dir", "link-out",
		}, &out, &stderr)
		if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), "Cannot safely publish or reuse the output directory.") {
			t.Fatalf("symlink output check: code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
		}
		if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
			t.Fatalf("symlink target was modified: %v, %v", entries, err)
		}
	}
}

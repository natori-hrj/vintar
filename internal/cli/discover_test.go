package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverRejectsUnsafeSpec(t *testing.T) {
	parent := t.TempDir()
	cwd := filepath.Join(parent, "work")
	if err := os.Mkdir(cwd, 0755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)

	bad := filepath.Join(parent, "private-malformed.json")
	if err := os.WriteFile(bad, []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(parent, "valid.json")
	if err := os.WriteFile(valid, []byte(`{"openapi":"3.1.0","paths":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(cwd, "link.json")
	if err := os.Symlink(bad, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	dangling := filepath.Join(cwd, "dangling.json")
	if err := os.Symlink(filepath.Join(parent, "absent-subdir", "absent.json"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, spec string
	}{
		{"absolute malformed", bad},
		{"absolute valid", valid},
		{"parent traversal", "../private-absent/other.json"},
		{"relative symlink", "link.json"},
		{"relative dangling symlink", "dangling.json"},
		{"missing", "private-absent.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"discover", "--spec", tc.spec, "--selection", "private-selection.toml", "--drafts-dir", "drafts"}, &out, &errOut)
			if code != 2 || out.Len() != 0 || !bytes.Contains(errOut.Bytes(), []byte("invalid OpenAPI spec")) ||
				bytes.Contains(errOut.Bytes(), []byte(tc.spec)) {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, &out, &errOut)
			}
			if _, err := os.Stat("drafts"); !os.IsNotExist(err) {
				t.Fatalf("drafts should not exist, stat error = %v", err)
			}
		})
	}
}

func TestDiscoverSelectionParseDiagnostic(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	spec, selection, output := "openapi.json", "selection.toml", "report.json"
	if err := os.WriteFile(spec, []byte(`{"openapi":"3.1.0","paths":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, selection, want string
	}{
		{"malformed", `private_key = ["private-value"`, "Error: Invalid selection TOML. Use version = 1 and an approved list of inventory input IDs.\n"},
		{"non UTF-8", "\xff", "Error: Invalid selection TOML. Use version = 1 and an approved list of inventory input IDs.\n"},
		{"extra key", "version = 1\napproved = []\nprivate_key = true", "Error: Invalid selection keys. Use only version and approved.\n"},
		{"two wrong keys", "version = 1\nprivate_key = []", "Error: Invalid selection keys. Use only version and approved.\n"},
		{"wrong schema", "version = true\napproved = []", "Error: Invalid selection schema. Set version = 1 and approved to an array of input IDs.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(selection, []byte(tc.selection), 0600); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{"discover", "--spec", spec, "--selection", selection, "--output", output}, &out, &errOut)
			if code != 2 || out.Len() != 0 || !bytes.HasPrefix(errOut.Bytes(), []byte("Error: input: ")) ||
				!bytes.HasSuffix(errOut.Bytes(), []byte(tc.want[len("Error: "):])) {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, &out, &errOut)
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatalf("report should not exist, stat error = %v", err)
			}
		})
	}
}

func TestDiscoverRepeatedSeparatorsStayInsideCWD(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("sub", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("sub/openapi.json", []byte(`{"openapi":"3.1.0","paths":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("selection.toml", []byte("version = 1\napproved = []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(t.Context(), []string{"discover", "--spec", "sub//openapi.json", "--selection", "selection.toml", "--drafts-dir", "drafts"}, &out, &errOut)
	if code != 0 || out.Len() == 0 || errOut.Len() != 0 {
		t.Fatalf("cwd-relative discovery failed: exit=%d, stdout=%s, stderr=%s", code, &out, &errOut)
	}
}
func TestDiscoverDraftCanBeReviewedOffline(t *testing.T) {
	const inputID = "input-24a9c3cf0c3d01709121ac0d09079903"
	const name = "one\u2028two.json"
	const spec = `{"openapi":"3.1.0","paths":{"/a":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"}}]}}}}`
	const answers = `{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"private-baseline-marker"}}}`
	dir := t.TempDir()
	t.Chdir(dir)
	filename := name
	if err := os.WriteFile(filename, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("selection.toml", []byte("version = 1\napproved = [\""+inputID+"\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"discover", "--spec", filename, "--selection", "selection.toml", "--drafts-dir", "drafts"}, &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, &errOut)
	}
	if err := os.WriteFile("answers.json", []byte(answers), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code = Run(t.Context(), []string{"review-draft", "--spec", filename, "--draft", "drafts/drafts.json",
		"--input-id", inputID, "--answers", "answers.json", "--output", "review.json"}, &out, &errOut)
	if code != 0 || errOut.Len() != 0 || !bytes.Contains(out.Bytes(), []byte(inputID)) {
		t.Fatalf("review: exit=%d stdout=%q stderr=%q", code, &out, &errOut)
	}
	report, err := os.ReadFile("review.json")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(report, []byte("private-baseline-marker")) {
		t.Fatalf("review disclosed a baseline value: %q", report)
	}
}

package acceptance

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func checkAliasedWorkspace(t *testing.T, root, binary string) {
	parent := t.TempDir()
	physical := filepath.Join(parent, "physical")
	if err := os.Mkdir(physical, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(physical, alias); err != nil {
		t.Skipf("workspace symlink unavailable: %v", err)
	}
	writeOfflineFixture(t, physical, "openapi.json", readFixture(t, root, "tests/fixtures/discovery/openapi30.json"))
	writeOfflineFixture(t, physical, "selection.toml", []byte("version = 1\napproved = [\"input-24a9c3cf0c3d01709121ac0d09079903\"]\n"))
	writeOfflineFixture(t, physical, "answers.json", []byte(`{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"fixture-baseline"}}}`))

	var firstDraft, firstReview []byte
	for i, workspace := range []string{physical, alias} {
		directory := filepath.Base(workspace)
		draft := directory + "/drafts.json"
		output := directory + "/review.json"
		export := runProduct(t, binary, workspace, "discover", "--spec", "./openapi.json",
			"--selection", "selection.toml", "--drafts-dir", directory)
		if export.code != 0 || export.stderr != "" {
			t.Fatalf("draft export: %+v", export)
		}
		review := runProduct(t, binary, workspace, "review-draft", "--spec", "openapi.json",
			"--draft", draft, "--input-id", "input-24a9c3cf0c3d01709121ac0d09079903",
			"--answers", "answers.json", "--output", output)
		if review.code != 0 || review.stderr != "" {
			t.Fatalf("draft review: %+v", review)
		}
		draftBytes := readFixture(t, physical, draft)
		reviewBytes := readFixture(t, physical, output)
		if i == 0 {
			firstDraft, firstReview = draftBytes, reviewBytes
		} else if !bytes.Equal(firstDraft, draftBytes) || !bytes.Equal(firstReview, reviewBytes) {
			t.Fatal("workspace alias changed the relative source label or result")
		}
	}
}

func checkConcurrentPublication(t *testing.T, root, binary string) {
	cwd := t.TempDir()
	spec := readFixture(t, root, "tests/fixtures/discovery/openapi30.json")
	names := []string{"first", "second"}
	expected := make([][]byte, len(names))
	for i, name := range names {
		writeOfflineFixture(t, cwd, name+".json", spec)
		got := runProduct(t, binary, cwd, "discover", "--spec", name+".json", "--output", name+"-report.json")
		if got.code != 0 {
			t.Fatalf("reference artifact: %+v", got)
		}
		expected[i] = readFixture(t, cwd, name+"-report.json")
	}
	if bytes.Equal(expected[0], expected[1]) {
		t.Fatal("reference reports need distinguishable contents")
	}
	var group sync.WaitGroup
	start := make(chan struct{})
	results := make([]invocation, len(names))
	for i, name := range names {
		group.Go(func() {
			<-start
			results[i] = runProduct(t, binary, cwd, "discover", "--spec", name+".json", "--output", "shared.json")
		})
	}
	close(start)
	group.Wait()
	winners := 0
	for i, result := range results {
		switch result.code {
		case 0:
			winners++
			if !bytes.Equal(expected[i], readFixture(t, cwd, "shared.json")) {
				t.Fatal("winning artifact was overwritten or incomplete")
			}
		case 2:
			if result.stdout != "" {
				t.Fatalf("loser reported success: %+v", result)
			}
		default:
			t.Fatalf("unexpected publication result: %+v", result)
		}
	}
	if winners != 1 {
		t.Fatalf("expected one publisher, got %+v", results)
	}
	entries, err := os.ReadDir(cwd)
	if err != nil || len(entries) != 5 {
		t.Fatalf("publication left staging artifacts: %v, %v", entries, err)
	}
}

func checkUnsafeWorkspacePaths(t *testing.T, binary string) {
	parent := t.TempDir()
	cwd := filepath.Join(parent, "work")
	if err := os.Mkdir(cwd, 0700); err != nil {
		t.Fatal(err)
	}
	spec := []byte(`{"openapi":"3.1.0","paths":{}}`)
	writeOfflineFixture(t, parent, "outside.json", spec)
	writeOfflineFixture(t, cwd, "spec.json", spec)
	if err := os.Mkdir(filepath.Join(cwd, "ordinary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(parent, "outside.json"), filepath.Join(cwd, "linked-input.json")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, output string }{
		{"../outside.json", "new.json"},
		{filepath.Join(cwd, "spec.json"), "new.json"},
		{"ordinary/../spec.json", "new.json"},
		{"linked-input.json", "new.json"},
		{"ordinary", "new.json"},
		{"spec.json", "../outside-output.json"},
		{"spec.json", filepath.Join(cwd, "new.json")},
		{"spec.json", "ordinary/../new.json"},
		{"spec.json", "spec.json"},
	} {
		got := runProduct(t, binary, cwd, "discover", "--spec", tc.input, "--output", tc.output)
		if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: ") ||
			strings.Contains(got.stderr, parent) {
			t.Fatalf("unsafe path accepted or exposed: %+v for %+v", got, tc)
		}
	}
	for _, path := range []string{filepath.Join(cwd, "new.json"), filepath.Join(parent, "outside-output.json")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("rejected command published an artifact: %v", err)
		}
	}
	if !bytes.Equal(spec, readFixture(t, cwd, "spec.json")) ||
		!bytes.Equal(spec, readFixture(t, parent, "outside.json")) {
		t.Fatal("rejected command changed an input")
	}
	t.Run("internal-directory-link", func(t *testing.T) {
		if err := os.Symlink("ordinary", filepath.Join(cwd, "dir-link")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		writeOfflineFixture(t, cwd, "ordinary/input.json", spec)
		for _, args := range [][]string{
			{"--spec", "dir-link/input.json", "--output", "new.json"},
			{"--spec", "spec.json", "--output", "dir-link/new.json"},
		} {
			got := runProduct(t, binary, cwd, append([]string{"discover"}, args...)...)
			if got.code != 2 || got.stdout != "" {
				t.Fatalf("directory link accepted: %+v", got)
			}
		}
		if _, err := os.Lstat(filepath.Join(cwd, "ordinary", "new.json")); !os.IsNotExist(err) {
			t.Fatalf("rejected link published an artifact: %v", err)
		}
	})
}

package localfs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPublishDirOrReuse(t *testing.T) {
	tmp := t.TempDir()
	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	artifacts := []Artifact{
		{Name: "case-a.toml", Data: []byte("version = 2\n")},
		{Name: "manifest-v1.json", Data: []byte("{\"schema_version\":1}\n")},
	}

	// Fresh publish succeeds and leaves no staging directories behind.
	if err := PublishDirOrReuse(t.Context(), root, "out/cases", artifacts); err != nil {
		t.Fatalf("PublishDirOrReuse(fresh): %v", err)
	}
	for _, a := range artifacts {
		got, err := os.ReadFile(filepath.Join(tmp, "out", "cases", a.Name))
		if err != nil || !bytes.Equal(got, a.Data) {
			t.Fatalf("published %s = %q, %v; want %q", a.Name, got, err, a.Data)
		}
	}
	entries, err := os.ReadDir(filepath.Join(tmp, "out"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), stagePrefix) {
			t.Fatalf("staging directory leaked: %s", entry.Name())
		}
	}

	// Identical existing directory is reused.
	if err := PublishDirOrReuse(t.Context(), root, "out/cases", artifacts); err != nil {
		t.Fatalf("PublishDirOrReuse(reuse identical): %v", err)
	}

	// Existing different content is rejected without overwriting.
	modified := []Artifact{
		{Name: "case-a.toml", Data: []byte("version = 2\n# changed\n")},
		{Name: "manifest-v1.json", Data: []byte("{\"schema_version\":1}\n")},
	}
	if err := PublishDirOrReuse(t.Context(), root, "out/cases", modified); !errors.Is(err, os.ErrExist) {
		t.Fatalf("PublishDirOrReuse(different content) err = %v; want os.ErrExist", err)
	}
	got, err := os.ReadFile(filepath.Join(tmp, "out", "cases", "case-a.toml"))
	if err != nil || !bytes.Equal(got, artifacts[0].Data) {
		t.Fatalf("existing file was modified on rejected publish: %q, %v", got, err)
	}

	// Existing empty directory is NOT overwritten.
	if err := os.Mkdir(filepath.Join(tmp, "empty-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PublishDirOrReuse(t.Context(), root, "empty-dir", artifacts); !errors.Is(err, os.ErrExist) {
		t.Fatalf("PublishDirOrReuse(empty dir) err = %v; want os.ErrExist", err)
	}
	emptyEntries, err := os.ReadDir(filepath.Join(tmp, "empty-dir"))
	if err != nil || len(emptyEntries) != 0 {
		t.Fatalf("existing empty directory was modified: %v, %v", emptyEntries, err)
	}

	// Existing regular file at target path is rejected without overwriting.
	if err := os.WriteFile(filepath.Join(tmp, "existing-file"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PublishDirOrReuse(t.Context(), root, "existing-file", artifacts); !errors.Is(err, os.ErrExist) {
		t.Fatalf("PublishDirOrReuse(existing file) err = %v; want os.ErrExist", err)
	}

	// Cancelled context does not publish or leave staging dirs.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := PublishDirOrReuse(ctx, root, "cancelled-out", artifacts); !errors.Is(err, context.Canceled) {
		t.Fatalf("PublishDirOrReuse(cancelled) err = %v; want context.Canceled", err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "cancelled-out")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled publish created target: %v", err)
	}

	// Symlink at output path must be rejected without following it.
	if runtime.GOOS != "windows" {
		target := filepath.Join(tmp, "real-target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(tmp, "link-out")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := PublishDirOrReuse(t.Context(), root, "link-out", artifacts); err == nil {
			t.Fatal("PublishDirOrReuse accepted symlink output directory")
		}
		targetEntries, err := os.ReadDir(target)
		if err != nil || len(targetEntries) != 0 {
			t.Fatalf("symlink target was modified: %v, %v", targetEntries, err)
		}
	}
}

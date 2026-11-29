package localfs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishFileOrReuseOnlyAcceptsIdenticalOrdinaryFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	content := []byte("versioned artifact\n")
	if err := PublishFileOrReuse(t.Context(), root, "case.toml", content); err != nil {
		t.Fatal(err)
	}
	if err := PublishFileOrReuse(t.Context(), root, "case.toml", content); err != nil {
		t.Fatalf("identical artifact was not reused: %v", err)
	}
	if err := PublishFileOrReuse(t.Context(), root, "case.toml", []byte("different\n")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("different artifact was accepted: %v", err)
	}
	stored, err := os.ReadFile(dir + "/case.toml")
	if err != nil || !bytes.Equal(stored, content) {
		t.Fatalf("existing artifact changed: %q, %v", stored, err)
	}
}

type cancelAfterStaging struct {
	context.Context
	cancel  context.CancelFunc
	pattern string
}

func (ctx cancelAfterStaging) Err() error {
	if files, err := filepath.Glob(ctx.pattern); err == nil && len(files) != 0 {
		ctx.cancel()
	}
	return ctx.Context.Err()
}

func TestPublishFileOrReuseCancelsAfterStaging(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	staged := cancelAfterStaging{ctx, cancel, filepath.Join(dir, stagePrefix+"*", "case.toml")}
	if err := PublishFileOrReuse(staged, root, "case.toml", []byte("version = 1\n")); !errors.Is(err, context.Canceled) {
		t.Fatalf("publication after cancellation: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("cancellation left an artifact or staging file: %v, %v", entries, err)
	}
}

func TestCheckedDirectoryErrorPreservesDisappearance(t *testing.T) {
	cause := &os.PathError{Op: "open", Path: "output", Err: os.ErrNotExist}
	err := checkedDirectoryError(cause)
	var pathErr *os.PathError
	if !errors.Is(err, errPath) || !errors.Is(err, os.ErrNotExist) ||
		!errors.As(err, &pathErr) || pathErr != cause {
		t.Fatalf("checkedDirectoryError = %v; want unsafe path with original cause", err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := Publish(t.Context(), root, "missing", nil); err != nil {
		t.Fatalf("empty publish to initially absent directory: %v", err)
	}
}

func TestPublicAPIsRejectMissingWorkspaceAuthority(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	tests := []struct {
		name string
		call func() error
	}{
		{"open nil context", func() error { _, err := OpenDir(nil, root, "."); return err }},
		{"open nil root", func() error { _, err := OpenDir(t.Context(), nil, "."); return err }},
		{"read nil context", func() error { _, err := ReadFile(nil, root, "input.json", 1); return err }},
		{"read nil root", func() error { _, err := ReadFile(t.Context(), nil, "input.json", 1); return err }},
		{"publish nil context", func() error { return Publish(nil, root, ".", []Artifact{{Name: "output.json"}}) }},
		{"publish nil root", func() error { return Publish(t.Context(), nil, ".", []Artifact{{Name: "output.json"}}) }},
		{"publish file nil context", func() error { return PublishFile(nil, root, "output.json", nil) }},
		{"publish file nil root", func() error { return PublishFile(t.Context(), nil, "output.json", nil) }},
		{"reuse nil context", func() error { return PublishFileOrReuse(nil, root, "output.json", nil) }},
		{"reuse nil root", func() error { return PublishFileOrReuse(t.Context(), nil, "output.json", nil) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil {
				t.Fatal("missing workspace authority was accepted")
			}
		})
	}
}

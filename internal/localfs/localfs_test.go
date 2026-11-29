package localfs

import (
	"errors"
	"os"
	"testing"
)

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
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil {
				t.Fatal("missing workspace authority was accepted")
			}
		})
	}
}

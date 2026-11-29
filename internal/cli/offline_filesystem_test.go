package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/localfs"
)

func TestOfflineInputErrorClassification(t *testing.T) {
	t.Chdir(t.TempDir())
	const denied = "private-unreadable.json"
	if err := os.WriteFile(denied, []byte(`{"openapi":"3.1.0","paths":{}}`), 0000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("private-invalid.json", []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, tc := range []struct {
		spec, category string
		cause          error
	}{
		{"private-invalid.json", "input", nil},
		{"private-missing.json", "input", os.ErrNotExist},
		{denied, "operation", os.ErrPermission},
	} {
		t.Run(tc.spec, func(t *testing.T) {
			if tc.spec == denied {
				f, err := os.Open(denied)
				if err == nil {
					f.Close()
					t.Skip("host can read a mode-000 file")
				}
				if !errors.Is(err, os.ErrPermission) {
					t.Fatal(err)
				}
			}
			for _, command := range [][]string{
				{"discover"},
				{"review-draft", "--draft", "bundle.json", "--input-id", "input", "--answers", "answers.json"},
				{"inventory-post-json"},
				{"review-post-json", "--inventory", "inventory.json", "--answers", "answers.json"},
			} {
				args := append(command, "--spec", tc.spec, "--output", "report.json")
				var out, stderr bytes.Buffer
				if code := Run(t.Context(), args, &out, &stderr); code != 2 || out.Len() != 0 ||
					!strings.HasPrefix(stderr.String(), "Error: "+tc.category+": ") ||
					strings.Contains(stderr.String(), tc.spec) {
					t.Errorf("%s: exit=%d stdout=%q stderr=%q", command[0], code, &out, &stderr)
				}
				if _, err := os.Stat("report.json"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s: failed input created an artifact: %v", command[0], err)
				}
			}
			if _, err := localfs.ReadFile(t.Context(), root, tc.spec, 1024); !errors.Is(err, tc.cause) {
				t.Errorf("ReadFile cause = %v; want %v", err, tc.cause)
			}
		})
	}
}

func TestOfflineCancellationAfterStaging(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("spec.json", []byte(`{"openapi":"3.1.0","paths":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &cancelOnStaging{Context: ctx, cancel: cancel}
	var out, errOut bytes.Buffer
	code := Run(c, []string{"discover", "--spec", "spec.json", "--output", "out/report.json"}, &out, &errOut)
	if !c.staged || code != 130 || out.Len() != 0 || !strings.Contains(errOut.String(), "interrupted") {
		t.Fatalf("staged=%v exit=%d stdout=%q stderr=%q", c.staged, code, &out, &errOut)
	}
	if entries, err := os.ReadDir("out"); err != nil || len(entries) != 0 {
		t.Fatalf("canceled publication left an artifact: %v, %v", entries, err)
	}
}

type cancelOnStaging struct {
	context.Context
	cancel context.CancelFunc
	staged bool
}

func (c *cancelOnStaging) Err() error {
	if !c.staged {
		matches, _ := filepath.Glob("out/.vintar-stage-*/*")
		if len(matches) != 0 {
			c.staged = true
			c.cancel()
		}
	}
	return c.Context.Err()
}

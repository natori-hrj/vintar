//go:build linux || darwin

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOfflineRejectsFIFO(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := syscall.Mkfifo("pipe.json", 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(t.Context(), []string{"discover", "--spec", "pipe.json", "--output", "out.json"}, &out, &errOut)
	if code != 2 || out.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, &out, &errOut)
	}
	if _, err := os.Lstat("out.json"); !os.IsNotExist(err) {
		t.Fatalf("special input created an output: %v", err)
	}
}

func TestOfflinePublicationRejectsMovedDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("spec.json", []byte(`{"openapi":"3.1.0","paths":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := &moveOnCommit{Context: t.Context()}
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"discover", "--spec", "spec.json", "--output", "out/report.json"}, &stdout, &stderr)
	if ctx.checks != 3 || ctx.moveErr != nil || code != 2 || stdout.Len() != 0 {
		t.Fatalf("checks=%d move=%v exit=%d stdout=%q stderr=%q", ctx.checks, ctx.moveErr, code, &stdout, &stderr)
	}
	if entries, err := os.ReadDir("moved"); err != nil || len(entries) != 0 {
		t.Fatalf("moved directory contains an artifact: %v, %v", entries, err)
	}
}

type moveOnCommit struct {
	context.Context
	checks  int
	moveErr error
}

func (c *moveOnCommit) Err() error {
	if c.checks < 3 {
		matches, _ := filepath.Glob("out/.vintar-stage-*/*")
		if len(matches) != 0 {
			c.checks++
			if c.checks == 3 {
				c.moveErr = os.Rename("out", "moved")
			}
		}
	}
	return c.Context.Err()
}

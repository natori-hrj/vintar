package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

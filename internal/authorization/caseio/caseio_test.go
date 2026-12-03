package caseio_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/authorization/caseio"
)

const sampleCase = `
version = 1
id = "tenant-document-read"
type = "authorization.access"
category = "tenant_isolation"
environment_class = "ci-isolated"

[[identities]]
id = "public-user"
label = "public-user"
authentication = "none"

[[operations]]
id = "public-control"
identity_id = "public-user"
resource_id = "health"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "https://placeholder.invalid/health"
allowed_origin = "https://placeholder.invalid"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true
`

func TestLoadFileAcceptsRegularFileAndRejectsUnsafeInputs(t *testing.T) {
	dir := t.TempDir()
	casePath := filepath.Join(dir, "authorization.toml")
	if err := os.WriteFile(casePath, []byte(sampleCase), 0600); err != nil {
		t.Fatalf("write case: %v", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer root.Close()

	c, err := caseio.LoadFile(t.Context(), root, "authorization.toml")
	if err != nil {
		t.Fatalf("LoadFile regular file: %v", err)
	}
	if c.ID() != "tenant-document-read" {
		t.Fatalf("ID = %q; want tenant-document-read", c.ID())
	}

	// Reject symlinks without leaking path names.
	t.Run("rejects symlink", func(t *testing.T) {
		linkName := "symlink-canary.toml"
		if err := os.Symlink(casePath, filepath.Join(dir, linkName)); err != nil {
			const errorPrivilegeNotHeld = syscall.Errno(1314)
			if runtime.GOOS == "windows" && errors.Is(err, errorPrivilegeNotHeld) {
				t.Skip("Windows runner lacks the privilege to create a symlink")
			}
			t.Fatalf("symlink: %v", err)
		}
		_, err := caseio.LoadFile(t.Context(), root, linkName)
		checkClosedError(t, err, authorization.CodeUnreadable, linkName)
	})

	// Reject missing files without leaking path names.
	missingName := "missing-canary.toml"
	_, err = caseio.LoadFile(t.Context(), root, missingName)
	checkClosedError(t, err, authorization.CodeUnreadable, missingName)

	// Reject directories.
	subDir := "subdir-canary"
	if err := os.Mkdir(filepath.Join(dir, subDir), 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_, err = caseio.LoadFile(t.Context(), root, subDir)
	checkClosedError(t, err, authorization.CodeUnreadable, subDir)

	// Accept exact 64 KiB file.
	atLimitName := "at-limit.toml"
	atLimit := sampleCase + strings.Repeat(" ", authorization.MaxCaseBytes-len(sampleCase))
	if err := os.WriteFile(filepath.Join(dir, atLimitName), []byte(atLimit), 0600); err != nil {
		t.Fatalf("write at-limit: %v", err)
	}
	if _, err := caseio.LoadFile(t.Context(), root, atLimitName); err != nil {
		t.Fatalf("LoadFile exact 64 KiB file: %v", err)
	}

	// Reject oversized file (64 KiB + 1 byte) with consistent unreadable code.
	oversizedName := "oversized-canary.toml"
	oversized := sampleCase + strings.Repeat(" ", authorization.MaxCaseBytes-len(sampleCase)+1)
	if err := os.WriteFile(filepath.Join(dir, oversizedName), []byte(oversized), 0600); err != nil {
		t.Fatalf("write oversized: %v", err)
	}
	_, err = caseio.LoadFile(t.Context(), root, oversizedName)
	checkClosedError(t, err, authorization.CodeUnreadable, oversizedName)

	// Reject much larger file (> 64 KiB + 1) with the same unreadable code.
	hugeName := "huge-canary.toml"
	if err := os.WriteFile(filepath.Join(dir, hugeName), make([]byte, authorization.MaxCaseBytes+1024), 0600); err != nil {
		t.Fatalf("write huge: %v", err)
	}
	_, err = caseio.LoadFile(t.Context(), root, hugeName)
	checkClosedError(t, err, authorization.CodeUnreadable, hugeName)

	// Canceled context propagates context error.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := caseio.LoadFile(ctx, root, "authorization.toml"); err != context.Canceled {
		t.Fatalf("canceled context err = %v; want context.Canceled", err)
	}
}

func checkClosedError(t *testing.T, err error, want authorization.ValidationCode, canary string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	got, ok := authorization.CodeOf(err)
	if !ok || got != want {
		t.Fatalf("code = %q (ok=%v); want %q (err: %v)", got, ok, want, err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("error leaked path canary %q: %s", canary, err.Error())
	}
}

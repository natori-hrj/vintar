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

func TestLoadBatch(t *testing.T) {
	dir := t.TempDir()
	casesDir := filepath.Join(dir, "cases")
	if err := os.Mkdir(casesDir, 0750); err != nil {
		t.Fatalf("mkdir cases: %v", err)
	}
	caseA := strings.Replace(sampleCase, `id = "tenant-document-read"`, `id = "case-b"`, 1)
	caseB := strings.Replace(sampleCase, `id = "tenant-document-read"`, `id = "case-a"`, 1)
	if err := os.WriteFile(filepath.Join(casesDir, "01-first.toml"), []byte(caseA), 0600); err != nil {
		t.Fatalf("write 01-first: %v", err)
	}
	if err := os.WriteFile(filepath.Join(casesDir, "02-second.toml"), []byte(caseB), 0600); err != nil {
		t.Fatalf("write 02-second: %v", err)
	}
	// Non-.toml files in the directory are ignored.
	if err := os.WriteFile(filepath.Join(casesDir, "README.txt"), []byte("ignore me"), 0600); err != nil {
		t.Fatalf("write README: %v", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer root.Close()

	// Directory load preserves filename order.
	loaded, err := caseio.LoadBatch(t.Context(), root, "cases")
	if err != nil {
		t.Fatalf("LoadBatch dir: %v", err)
	}
	if len(loaded) != 2 || loaded[0].ID() != "case-b" || loaded[1].ID() != "case-a" {
		t.Fatalf("loaded order = %v; want [case-b, case-a]", []string{loaded[0].ID(), loaded[1].ID()})
	}

	// Single file load.
	single, err := caseio.LoadBatch(t.Context(), root, "cases/02-second.toml")
	if err != nil || len(single) != 1 || single[0].ID() != "case-a" {
		t.Fatalf("LoadBatch single: len=%d err=%v", len(single), err)
	}

	// Duplicate case ID rejected.
	dupDir := filepath.Join(dir, "dup")
	if err := os.Mkdir(dupDir, 0750); err != nil {
		t.Fatalf("mkdir dup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dupDir, "a.toml"), []byte(sampleCase), 0600); err != nil {
		t.Fatalf("write dup a: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dupDir, "b.toml"), []byte(sampleCase), 0600); err != nil {
		t.Fatalf("write dup b: %v", err)
	}
	if _, err := caseio.LoadBatch(t.Context(), root, "dup"); err == nil {
		t.Fatal("LoadBatch accepted duplicate case IDs")
	}

	// Empty directory rejected.
	emptyDir := filepath.Join(dir, "empty")
	if err := os.Mkdir(emptyDir, 0750); err != nil {
		t.Fatalf("mkdir empty: %v", err)
	}
	if _, err := caseio.LoadBatch(t.Context(), root, "empty"); err == nil {
		t.Fatal("LoadBatch accepted empty directory")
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

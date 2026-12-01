package localfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

func assertNoStagingDirs(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), stagePrefix) {
			t.Fatalf("staging directory leaked in %s: %s", dir, entry.Name())
		}
	}
}

func TestRenameDirNoReplaceRefusesExistingEmptyDir(t *testing.T) {
	tmp := t.TempDir()
	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := os.Mkdir(filepath.Join(tmp, "staging"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "staging", "case.toml"), []byte("version = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(tmp, "target"), 0o700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(filepath.Join(tmp, "target"))
	if err != nil {
		t.Fatal(err)
	}

	err = renameDirNoReplace(root, "staging", "target")
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("renameDirNoReplace onto existing empty dir err = %v; want os.ErrExist", err)
	}
	after, err := os.Lstat(filepath.Join(tmp, "target"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("existing empty directory was replaced during renameDirNoReplace")
	}
	entries, err := os.ReadDir(filepath.Join(tmp, "target"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("existing empty directory contents changed: %v, %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "staging", "case.toml")); err != nil {
		t.Fatalf("staging directory was disturbed on failed rename: %v", err)
	}
}

func TestPublishDirOrReusePublicationRaces(t *testing.T) {
	artifacts := []Artifact{
		{Name: "case-a.toml", Data: []byte("version = 2\n")},
		{Name: "manifest-v1.json", Data: []byte("{\"schema_version\":1}\n")},
	}

	t.Run("empty dir created right before rename is not overwritten", func(t *testing.T) {
		tmp := t.TempDir()
		root, err := os.OpenRoot(tmp)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		var racedInfo os.FileInfo
		beforePublishRename = func() {
			target := filepath.Join(tmp, "race-empty")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Errorf("hook Mkdir: %v", err)
				return
			}
			info, err := os.Lstat(target)
			if err != nil {
				t.Errorf("hook Lstat: %v", err)
				return
			}
			racedInfo = info
		}
		t.Cleanup(func() { beforePublishRename = nil })

		err = PublishDirOrReuse(t.Context(), root, "race-empty", artifacts)
		if !errors.Is(err, os.ErrExist) {
			t.Fatalf("PublishDirOrReuse err = %v; want os.ErrExist", err)
		}
		if racedInfo == nil {
			t.Fatal("beforePublishRename hook did not run")
		}
		after, err := os.Lstat(filepath.Join(tmp, "race-empty"))
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(racedInfo, after) {
			t.Fatal("concurrently created empty directory was overwritten")
		}
		entries, err := os.ReadDir(filepath.Join(tmp, "race-empty"))
		if err != nil || len(entries) != 0 {
			t.Fatalf("concurrently created empty directory was populated: %v, %v", entries, err)
		}
		assertNoStagingDirs(t, tmp)
	})

	t.Run("identical dir published right before rename is reused", func(t *testing.T) {
		tmp := t.TempDir()
		root, err := os.OpenRoot(tmp)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		var racedInfo os.FileInfo
		beforePublishRename = func() {
			target := filepath.Join(tmp, "race-same")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Errorf("hook Mkdir: %v", err)
				return
			}
			for _, a := range artifacts {
				if err := os.WriteFile(filepath.Join(target, a.Name), a.Data, 0o600); err != nil {
					t.Errorf("hook WriteFile: %v", err)
					return
				}
			}
			info, err := os.Lstat(target)
			if err != nil {
				t.Errorf("hook Lstat: %v", err)
				return
			}
			racedInfo = info
		}
		t.Cleanup(func() { beforePublishRename = nil })

		if err := PublishDirOrReuse(t.Context(), root, "race-same", artifacts); err != nil {
			t.Fatalf("PublishDirOrReuse(concurrent identical): %v", err)
		}
		after, err := os.Lstat(filepath.Join(tmp, "race-same"))
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(racedInfo, after) {
			t.Fatal("concurrently published identical directory was replaced instead of reused")
		}
		assertNoStagingDirs(t, tmp)
	})

	if runtime.GOOS != "windows" {
		t.Run("symlink created right before rename is rejected", func(t *testing.T) {
			tmp := t.TempDir()
			root, err := os.OpenRoot(tmp)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()

			realTarget := filepath.Join(tmp, "real-target")
			if err := os.Mkdir(realTarget, 0o700); err != nil {
				t.Fatal(err)
			}
			beforePublishRename = func() {
				if err := os.Symlink(realTarget, filepath.Join(tmp, "race-link")); err != nil {
					t.Errorf("hook Symlink: %v", err)
				}
			}
			t.Cleanup(func() { beforePublishRename = nil })

			err = PublishDirOrReuse(t.Context(), root, "race-link", artifacts)
			if !errors.Is(err, errPath) {
				t.Fatalf("PublishDirOrReuse(concurrent symlink) err = %v; want errPath", err)
			}
			linkInfo, err := os.Lstat(filepath.Join(tmp, "race-link"))
			if err != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("concurrent symlink was overwritten: %v, %v", linkInfo, err)
			}
			entries, err := os.ReadDir(realTarget)
			if err != nil || len(entries) != 0 {
				t.Fatalf("symlink target was modified: %v, %v", entries, err)
			}
			assertNoStagingDirs(t, tmp)
		})
	}
}

func TestPublishDirOrReuseConcurrentEmptyDirRace(t *testing.T) {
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

	for i := range 25 {
		name := fmt.Sprintf("iter-%02d", i)
		target := filepath.Join(tmp, name)
		start := make(chan struct{})
		var (
			wg         sync.WaitGroup
			pubErr     error
			mkdirErr   error
			mkdirInode os.FileInfo
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			pubErr = PublishDirOrReuse(t.Context(), root, name, artifacts)
		}()
		go func() {
			defer wg.Done()
			<-start
			mkdirErr = os.Mkdir(target, 0o700)
			if mkdirErr == nil {
				mkdirInode, _ = os.Lstat(target)
			}
		}()
		close(start)
		wg.Wait()

		switch {
		case mkdirErr == nil:
			if !errors.Is(pubErr, os.ErrExist) {
				t.Fatalf("iter %d: Mkdir succeeded, but PublishDirOrReuse returned %v; want os.ErrExist", i, pubErr)
			}
			after, err := os.Lstat(target)
			if err != nil {
				t.Fatalf("iter %d: Lstat after race: %v", i, err)
			}
			if mkdirInode != nil && !os.SameFile(mkdirInode, after) {
				t.Fatalf("iter %d: empty directory created by concurrent Mkdir was replaced", i)
			}
			entries, err := os.ReadDir(target)
			if err != nil || len(entries) != 0 {
				t.Fatalf("iter %d: empty directory was populated: %v, %v", i, entries, err)
			}
		case pubErr == nil:
			if !errors.Is(mkdirErr, os.ErrExist) {
				t.Fatalf("iter %d: PublishDirOrReuse succeeded, but Mkdir returned %v; want os.ErrExist", i, mkdirErr)
			}
			for _, a := range artifacts {
				got, err := os.ReadFile(filepath.Join(target, a.Name))
				if err != nil || !bytes.Equal(got, a.Data) {
					t.Fatalf("iter %d: published %s corrupted: %q, %v", i, a.Name, got, err)
				}
			}
		default:
			t.Fatalf("iter %d: both operations failed: pub=%v mkdir=%v", i, pubErr, mkdirErr)
		}
	}
	assertNoStagingDirs(t, tmp)
}

func TestPublishDirOrReuseRelativeRootAfterChdir(t *testing.T) {
	rootDir := t.TempDir()
	otherDir := t.TempDir()

	t.Chdir(rootDir)
	root, err := os.OpenRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Change working directory after opening the relative root. Publication
	// must remain anchored to rootDir's open handle, not the new cwd.
	t.Chdir(otherDir)

	artifacts := []Artifact{
		{Name: "case-a.toml", Data: []byte("version = 2\n")},
		{Name: "manifest-v1.json", Data: []byte("{\"schema_version\":1}\n")},
	}
	if err := PublishDirOrReuse(t.Context(), root, "out/cases", artifacts); err != nil {
		t.Fatalf("PublishDirOrReuse after chdir: %v", err)
	}
	for _, a := range artifacts {
		got, err := os.ReadFile(filepath.Join(rootDir, "out", "cases", a.Name))
		if err != nil || !bytes.Equal(got, a.Data) {
			t.Fatalf("published %s in original root = %q, %v; want %q", a.Name, got, err, a.Data)
		}
	}
	if _, err := os.Lstat(filepath.Join(otherDir, "out")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publish leaked into new working directory: %v", err)
	}
	assertNoStagingDirs(t, filepath.Join(rootDir, "out"))
}

func TestEncodeWindowsFileRenameInfo(t *testing.T) {
	// 64-bit layout: ReplaceIfExists(1)+pad(7), RootDirectory(8), FileNameLength(4), FileName(UTF-16LE).
	const handle64 = uint64(0x0102030405060708)
	buf64, err := encodeWindowsFileRenameInfo(handle64, "café", 8)
	if err != nil {
		t.Fatalf("encodeWindowsFileRenameInfo(64): %v", err)
	}
	if len(buf64) != 32 { // 20 + 8 bytes = 28 -> aligned to 32
		t.Fatalf("len(buf64) = %d; want 32", len(buf64))
	}
	if buf64[0] != 0 {
		t.Fatalf("ReplaceIfExists = %d; want 0", buf64[0])
	}
	if got := binary.LittleEndian.Uint64(buf64[8:16]); got != handle64 {
		t.Fatalf("RootDirectory = %#x; want %#x", got, handle64)
	}
	if got := binary.LittleEndian.Uint32(buf64[16:20]); got != 8 {
		t.Fatalf("FileNameLength = %d; want 8", got)
	}
	wantUTF16 := []uint16{'c', 'a', 'f', 0x00e9}
	for i, want := range wantUTF16 {
		got := binary.LittleEndian.Uint16(buf64[20+i*2 : 22+i*2])
		if got != want {
			t.Fatalf("FileName[%d] = %#04x; want %#04x", i, got, want)
		}
	}

	// Single-char name must still meet minimum sizeof(FILE_RENAME_INFORMATION).
	short64, err := encodeWindowsFileRenameInfo(handle64, "a", 8)
	if err != nil || len(short64) < 24 {
		t.Fatalf("short64 len = %d, err = %v; want >= 24", len(short64), err)
	}

	// 32-bit layout: ReplaceIfExists(1)+pad(3), RootDirectory(4), FileNameLength(4), FileName(UTF-16LE).
	const handle32 = uint64(0x11223344)
	buf32, err := encodeWindowsFileRenameInfo(handle32, "out", 4)
	if err != nil {
		t.Fatalf("encodeWindowsFileRenameInfo(32): %v", err)
	}
	if len(buf32) != 20 { // 12 + 6 = 18 -> aligned to 20
		t.Fatalf("len(buf32) = %d; want 20", len(buf32))
	}
	if buf32[0] != 0 {
		t.Fatalf("32-bit ReplaceIfExists = %d; want 0", buf32[0])
	}
	if got := binary.LittleEndian.Uint32(buf32[4:8]); got != uint32(handle32) {
		t.Fatalf("32-bit RootDirectory = %#x; want %#x", got, handle32)
	}
	if got := binary.LittleEndian.Uint32(buf32[8:12]); got != 6 {
		t.Fatalf("32-bit FileNameLength = %d; want 6", got)
	}

	// Empty and NUL-containing names must be rejected.
	if _, err := encodeWindowsFileRenameInfo(handle64, "", 8); err == nil {
		t.Fatal("empty name was accepted")
	}
	if _, err := encodeWindowsFileRenameInfo(handle64, "a\x00b", 8); err == nil {
		t.Fatal("NUL-containing name was accepted")
	}
}

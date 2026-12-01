package localfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// PublishDirOrReuse renders all artifacts into a sibling staging directory and
// publishes the complete directory with one atomic directory rename. If
// directory already exists, it is reused only when it is an ordinary,
// non-symlink directory containing exactly the expected artifact names and
// byte-for-byte contents. An existing different directory (including an empty
// directory), symlink, cancellation, or publication race fails without
// overwriting it or exposing a partial set.
func PublishDirOrReuse(ctx context.Context, root *os.Root, directory string, artifacts []Artifact) error {
	if ctx == nil || root == nil {
		return errAccess
	}
	if len(artifacts) == 0 {
		return errPublish
	}
	targetPath, err := filePath(directory)
	if err != nil {
		return err
	}
	expected := make(map[string][]byte, len(artifacts))
	for _, artifact := range artifacts {
		name, err := filePath(artifact.Name)
		if err != nil || name != artifact.Name || filepath.Base(name) != name ||
			strings.HasPrefix(strings.ToLower(name), stagePrefix) {
			return errPath
		}
		if _, dup := expected[artifact.Name]; dup {
			return errPublish
		}
		expected[artifact.Name] = artifact.Data
	}

	parentDir := filepath.Dir(targetPath)
	leaf := filepath.Base(targetPath)
	if strings.HasPrefix(strings.ToLower(leaf), stagePrefix) {
		return errPath
	}

	parent, err := openDir(ctx, root, parentDir, true)
	if err != nil {
		return err
	}
	defer parent.Close()

	// Check before staging so an existing directory (including an empty
	// directory) is never silently replaced by POSIX rename.
	if info, statErr := parent.Lstat(leaf); statErr == nil {
		if !ordinary(info) {
			return errPath
		}
		if !info.IsDir() {
			return os.ErrExist
		}
		return verifyExistingDir(ctx, root, targetPath, expected)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return errPublish
	}

	staging := stagePrefix + rand.Text()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := parent.Mkdir(staging, 0700); err != nil {
		return errPublish
	}
	stage, err := openComponent(context.WithoutCancel(ctx), parent, staging, false)
	if err != nil {
		return err
	}
	stagedDir, err := stage.Stat(".")
	if err != nil {
		_ = stage.Close()
		return errPublish
	}

	published := false
	stageClosed := false
	defer func() {
		if published {
			return
		}
		cleanup := stage
		if stageClosed {
			if !matchesDirectory(parent, staging, stagedDir) {
				return
			}
			var openErr error
			cleanup, openErr = openComponent(context.WithoutCancel(ctx), parent, staging, false)
			if openErr != nil {
				return
			}
		}
		for _, artifact := range artifacts {
			_ = cleanup.Remove(artifact.Name)
		}
		_ = cleanup.Close()
		if matchesDirectory(parent, staging, stagedDir) {
			_ = parent.Remove(staging)
		}
	}()

	files := make([]os.FileInfo, 0, len(artifacts))
	for _, artifact := range artifacts {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := stageFile(stage, artifact)
		if err != nil {
			return err
		}
		files = append(files, info)
	}
	for index, artifact := range artifacts {
		info, err := stage.Lstat(artifact.Name)
		if err != nil || !SameSnapshot(files[index], info) {
			return errPublish
		}
	}
	// Close the staging root before renaming so Windows permits the rename.
	stageClosed = true
	if err := stage.Close(); err != nil {
		return errPublish
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !sameDirectory(ctx, root, parentDir, parent) || !matchesDirectory(parent, staging, stagedDir) {
		return errPublish
	}
	if _, statErr := parent.Lstat(leaf); statErr == nil {
		if reuseErr := verifyExistingDir(ctx, root, targetPath, expected); reuseErr == nil {
			return nil
		}
		return os.ErrExist
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return errPublish
	}

	if err := parent.Rename(staging, leaf); err != nil {
		if errors.Is(err, os.ErrExist) {
			if reuseErr := verifyExistingDir(ctx, root, targetPath, expected); reuseErr == nil {
				return nil
			}
			return os.ErrExist
		}
		// On POSIX, renaming onto an existing non-empty directory returns
		// ENOTEMPTY/EEXIST. Check if an identical directory was published
		// concurrently before reporting ErrExist.
		if _, statErr := parent.Lstat(leaf); statErr == nil {
			if reuseErr := verifyExistingDir(ctx, root, targetPath, expected); reuseErr == nil {
				return nil
			}
			return os.ErrExist
		}
		return errPublish
	}
	published = true

	committed := context.WithoutCancel(ctx)
	if !sameDirectory(committed, root, parentDir, parent) || !matchesDirectory(parent, leaf, stagedDir) {
		return errPublish
	}
	return nil
}

func verifyExistingDir(ctx context.Context, root *os.Root, targetPath string, expected map[string][]byte) error {
	dir, err := OpenDir(ctx, root, targetPath)
	if err != nil {
		if errors.Is(err, errPath) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return os.ErrExist
	}
	defer dir.Close()

	before, err := dir.Stat(".")
	if err != nil || !ordinary(before) {
		return os.ErrExist
	}
	f, err := dir.Open(".")
	if err != nil {
		return os.ErrExist
	}
	defer f.Close()

	seen := make(map[string]bool, len(expected))
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := f.ReadDir(128)
		if err != nil && err != io.EOF {
			return os.ErrExist
		}
		for _, entry := range entries {
			name := entry.Name()
			want, ok := expected[name]
			if !ok || seen[name] {
				return os.ErrExist
			}
			seen[name] = true
			existing, readErr := ReadFile(ctx, dir, name, int64(len(want)))
			if readErr != nil || !bytes.Equal(existing.Data, want) {
				return os.ErrExist
			}
		}
		if err == io.EOF {
			break
		}
	}
	if len(seen) != len(expected) {
		return os.ErrExist
	}
	current, err := OpenDir(ctx, root, targetPath)
	if err != nil {
		return os.ErrExist
	}
	defer current.Close()
	after, err := current.Stat(".")
	if err != nil || !SameSnapshot(before, after) {
		return os.ErrExist
	}
	return ctx.Err()
}

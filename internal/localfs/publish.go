package localfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errPublish = errors.New("cannot publish artifact safely")

const stagePrefix = ".vintar-stage-"

type Artifact struct {
	Name string
	Data []byte
}

func PublishFile(ctx context.Context, root *os.Root, path string, data []byte) error {
	name, err := filePath(path)
	if err != nil {
		return err
	}
	return Publish(ctx, root, filepath.Dir(name), []Artifact{{Name: filepath.Base(name), Data: data}})
}

// PublishFileOrReuse exclusively publishes data, or accepts an existing
// bounded ordinary file only when its complete contents are identical.
func PublishFileOrReuse(ctx context.Context, root *os.Root, path string, data []byte) error {
	err := PublishFile(ctx, root, path, data)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	existing, readErr := ReadFile(ctx, root, path, int64(len(data)))
	if errors.Is(readErr, errTooLarge) {
		return err
	}
	if readErr != nil {
		return readErr
	}
	if !bytes.Equal(existing.Data, data) {
		return err
	}
	return nil
}

// Publish stages each file before committing any of them. A link is the
// no-replace commit point for each artifact. If a later link fails or is
// canceled, earlier complete artifacts remain in place.
func Publish(ctx context.Context, root *os.Root, directory string, artifacts []Artifact) error {
	if ctx == nil || root == nil {
		return errAccess
	}
	for _, artifact := range artifacts {
		name, err := filePath(artifact.Name)
		if err != nil || name != artifact.Name || filepath.Base(name) != name ||
			strings.HasPrefix(strings.ToLower(name), stagePrefix) {
			return errPath
		}
	}
	parent, err := openDir(ctx, root, directory, len(artifacts) > 0)
	if err != nil {
		if len(artifacts) == 0 && !errors.Is(err, errPath) && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer parent.Close()
	if len(artifacts) == 0 {
		return ctx.Err()
	}
	for _, artifact := range artifacts {
		_, err := parent.Lstat(artifact.Name)
		if err == nil {
			return os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			return errPublish
		}
	}

	staging := stagePrefix + rand.Text()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := parent.Mkdir(staging, 0700); err != nil {
		return errPublish
	}
	// Once the staging directory exists, acquire its identity so cancellation
	// can use the same cleanup path as any other failure.
	stage, err := openComponent(context.WithoutCancel(ctx), parent, staging, false)
	if err != nil {
		// The new directory can be removed only when we have opened and
		// identified it. Do not delete an unverified path.
		return err
	}
	stagedDir, err := stage.Stat(".")
	if err != nil {
		stage.Close()
		return errPublish
	}
	defer func() {
		for _, artifact := range artifacts {
			_ = stage.Remove(artifact.Name)
		}
		// Windows does not remove a directory while its Root is open.
		_ = stage.Close()
		if matchesDirectory(parent, staging, stagedDir) {
			_ = parent.Remove(staging)
		}
	}()

	committed := context.WithoutCancel(ctx)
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
		if err := ctx.Err(); err != nil {
			return err
		}
		if !sameDirectory(ctx, root, directory, parent) || !matchesDirectory(parent, staging, stagedDir) {
			return errPublish
		}
		info, err := stage.Lstat(artifact.Name)
		if err != nil || !SameSnapshot(files[index], info) {
			return errPublish
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Resolve from the original root at the commit, rather than writing
		// through a destination directory that might have been moved.
		source := filepath.Join(directory, staging, artifact.Name)
		destination := filepath.Join(directory, artifact.Name)
		if err := root.Link(source, destination); err != nil {
			if errors.Is(err, os.ErrExist) {
				return os.ErrExist
			}
			return errPublish
		}
		// A path change during the system call must not look like success.
		if !sameDirectory(committed, root, directory, parent) {
			return errPublish
		}
		published, err := parent.Lstat(artifact.Name)
		if err != nil || !ordinary(published) || !os.SameFile(files[index], published) {
			return errPublish
		}
	}
	return nil
}

func matchesDirectory(parent *os.Root, name string, expected os.FileInfo) bool {
	info, err := parent.Lstat(name)
	return err == nil && info.IsDir() && ordinary(info) && os.SameFile(expected, info)
}

func sameDirectory(ctx context.Context, root *os.Root, name string, expected *os.Root) bool {
	current, err := OpenDir(ctx, root, name)
	if err != nil {
		return false
	}
	defer current.Close()
	info, err := expected.Stat(".")
	return err == nil && matchesDirectory(current, ".", info)
}

func stageFile(stage *os.Root, artifact Artifact) (os.FileInfo, error) {
	f, err := stage.OpenFile(artifact.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errPublish
	}
	_, writeErr := f.Write(artifact.Data)
	syncErr := f.Sync()
	info, statErr := f.Stat()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || statErr != nil || closeErr != nil {
		return nil, errPublish
	}
	// Windows can finalize write times at close.
	current, err := stage.Lstat(artifact.Name)
	if err != nil || !current.Mode().IsRegular() || !ordinary(current) ||
		!os.SameFile(info, current) || current.Size() != int64(len(artifact.Data)) {
		return nil, errPublish
	}
	return current, nil
}

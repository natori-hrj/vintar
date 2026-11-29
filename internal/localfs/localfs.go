// Package localfs reads and publishes offline files beneath an opened os.Root.
package localfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

var (
	errPath     = errors.New("expected a safe path relative to the workspace")
	errInput    = errors.New("cannot read a bounded regular file")
	errTooLarge = fmt.Errorf("%w: size exceeds the read limit", errInput)
	errAccess   = errors.New("workspace context and root are required")
)

// ErrReadIO identifies an operational failure while reading an offline input.
var ErrReadIO = errors.New("offline input I/O failed")

type Input struct {
	Data  []byte
	Label string // Slash-separated path relative to the supplied root.
	Info  os.FileInfo
}

// relative checks the original components before cleaning. The opened root
// may itself be an alias, but a caller cannot name a parent of that root.
func relative(name string) (string, error) {
	if !utf8.ValidString(name) || !filepath.IsLocal(name) || strings.ContainsRune(name, 0) {
		return "", errPath
	}
	for part := range strings.SplitSeq(filepath.ToSlash(name), "/") {
		if part == ".." || (runtime.GOOS == "windows" && part != "." &&
			(strings.ContainsRune(part, ':') || strings.TrimRight(part, ". ") != part)) {
			return "", errPath
		}
	}
	return filepath.Clean(name), nil
}

func filePath(raw string) (string, error) {
	name, err := relative(raw)
	if err != nil {
		return "", err
	}
	_, leaf := filepath.Split(raw)
	if leaf == "" || leaf == "." || name == "." {
		return "", errPath
	}
	return name, nil
}

// FileLabel returns the normalized slash-separated workspace-relative label
// used by Input.Label, without requiring the file to exist.
func FileLabel(raw string) (string, error) {
	name, err := filePath(raw)
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(name), nil
}

// OpenDir opens an existing directory without accepting linked components.
func OpenDir(ctx context.Context, root *os.Root, name string) (*os.Root, error) {
	if ctx == nil || root == nil {
		return nil, errAccess
	}
	return openDir(ctx, root, name, false)
}

func openDir(ctx context.Context, root *os.Root, name string, create bool) (*os.Root, error) {
	name, err := relative(name)
	if err != nil {
		return nil, err
	}
	parent := root
	for part := range strings.SplitSeq(filepath.ToSlash(name), "/") {
		next, err := openComponent(ctx, parent, part, create)
		if parent != root {
			parent.Close()
		}
		if err != nil {
			return nil, err
		}
		parent = next
	}
	return parent, nil
}

func openComponent(ctx context.Context, parent *os.Root, name string, create bool) (*os.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := parent.Lstat(name)
	if create && errors.Is(err, os.ErrNotExist) {
		if err := parent.Mkdir(name, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		before, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if !before.IsDir() || !ordinary(before) {
		return nil, errPath
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, checkedDirectoryError(err)
	}
	opened, openErr := child.Stat(".")
	linked, linkErr := parent.Lstat(name)
	if openErr != nil || linkErr != nil {
		child.Close()
		err := openErr
		if err == nil {
			err = linkErr
		}
		return nil, checkedDirectoryError(err)
	}
	if !ordinary(opened) || !ordinary(linked) ||
		!os.SameFile(before, opened) || !os.SameFile(before, linked) {
		child.Close()
		return nil, errPath
	}
	return child, nil
}

// A directory that disappeared after Lstat must not look like an output
// directory that was absent from the start.
func checkedDirectoryError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %w", errPath, err)
	}
	return err
}

func ReadFile(ctx context.Context, root *os.Root, path string, limit int64) (Input, error) {
	if ctx == nil || root == nil {
		return Input{}, errAccess
	}
	name, err := filePath(path)
	if err != nil {
		return Input{}, err
	}
	parentName := filepath.Dir(name)
	parent, err := OpenDir(ctx, root, parentName)
	if err != nil {
		return Input{}, inputReadError(err)
	}
	defer parent.Close()

	leaf := filepath.Base(name)
	before, err := parent.Lstat(leaf)
	if err != nil {
		return Input{}, inputReadError(err)
	}
	if !before.Mode().IsRegular() || !ordinary(before) {
		return Input{}, errInput
	}
	if before.Size() > limit {
		return Input{}, errTooLarge
	}
	f, err := parent.OpenFile(leaf, readFlags, 0)
	if err != nil {
		return Input{}, inputReadError(err)
	}
	defer f.Close()
	if _, err := inputSnapshot(f, before); err != nil {
		return Input{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return Input{}, fmt.Errorf("%w: %w", ErrReadIO, err)
	}
	if int64(len(data)) != before.Size() {
		return Input{}, errInput
	}
	after, err := inputSnapshot(f, before)
	if err != nil {
		return Input{}, err
	}
	current, err := OpenDir(ctx, root, parentName)
	if err != nil {
		return Input{}, inputReadError(err)
	}
	defer current.Close()
	linked, err := current.Lstat(leaf)
	if err != nil {
		return Input{}, inputReadError(err)
	}
	if !SameSnapshot(before, linked) {
		return Input{}, errInput
	}
	if err := ctx.Err(); err != nil {
		return Input{}, err
	}
	return Input{Data: data, Label: filepath.ToSlash(name), Info: after}, nil
}

func inputReadError(err error) error {
	if errors.Is(err, errPath) || errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || isSymlinkLoop(err) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrReadIO, err)
}

func inputSnapshot(f *os.File, before os.FileInfo) (os.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReadIO, err)
	}
	if !SameSnapshot(before, info) {
		return nil, errInput
	}
	single, err := singleLink(f, info)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReadIO, err)
	}
	if !single {
		return nil, errInput
	}
	return info, nil
}

// SameSnapshot checks identity and the available change metadata.
func SameSnapshot(a, b os.FileInfo) bool {
	return ordinary(a) && ordinary(b) && a.Mode() == b.Mode() &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) &&
		os.SameFile(a, b) && sameChangeTime(a, b)
}

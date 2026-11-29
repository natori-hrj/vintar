// Package localfs reads and publishes offline files beneath an opened os.Root.
package localfs

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

var (
	errPath   = errors.New("expected a safe path relative to the workspace")
	errInput  = errors.New("cannot read a bounded regular file")
	errAccess = errors.New("workspace context and root are required")
)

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
		return nil, err
	}
	opened, openErr := child.Stat(".")
	linked, linkErr := parent.Lstat(name)
	if openErr != nil || linkErr != nil || !ordinary(opened) || !ordinary(linked) ||
		!os.SameFile(before, opened) || !os.SameFile(before, linked) {
		child.Close()
		return nil, errPath
	}
	return child, nil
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
		return Input{}, err
	}
	defer parent.Close()

	leaf := filepath.Base(name)
	before, err := parent.Lstat(leaf)
	if err != nil || !before.Mode().IsRegular() || !ordinary(before) || before.Size() > limit {
		return Input{}, errInput
	}
	f, err := parent.OpenFile(leaf, readFlags, 0)
	if err != nil {
		return Input{}, errInput
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !SameSnapshot(before, opened) || !singleLink(f, opened) {
		return Input{}, errInput
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != before.Size() {
		return Input{}, errInput
	}
	after, err := f.Stat()
	if err != nil || !SameSnapshot(before, after) || !singleLink(f, after) {
		return Input{}, errInput
	}
	current, err := OpenDir(ctx, root, parentName)
	if err != nil {
		return Input{}, err
	}
	defer current.Close()
	linked, err := current.Lstat(leaf)
	if err != nil || !SameSnapshot(before, linked) {
		return Input{}, errInput
	}
	if err := ctx.Err(); err != nil {
		return Input{}, err
	}
	return Input{Data: data, Label: filepath.ToSlash(name), Info: after}, nil
}

// SameSnapshot checks identity and the available change metadata.
func SameSnapshot(a, b os.FileInfo) bool {
	return ordinary(a) && ordinary(b) && a.Mode() == b.Mode() &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) &&
		os.SameFile(a, b) && sameChangeTime(a, b)
}

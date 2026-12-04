// Package caseio loads Authorization Case v1 TOML files from an opened workspace
// root using bounded, symlink-safe regular-file reads via internal/localfs.
package caseio

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/localfs"
)

const maxBatchCases = 128

// LoadFile reads one bounded regular UTF-8 TOML file under root and validates
// it as an Authorization Case v1 document. It never echoes file paths or case
// content in returned errors.
func LoadFile(ctx context.Context, root *os.Root, path string) (authorization.Case, error) {
	file, err := localfs.ReadFile(ctx, root, path, authorization.MaxCaseBytes)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return authorization.Case{}, ctx.Err()
		}
		return authorization.Case{}, authorization.ErrUnreadable()
	}
	return authorization.Parse(file.Data)
}

type caseInput struct {
	name string
	info os.FileInfo
}

// LoadBatch reads one or more Authorization Case v1 TOML files from a
// workspace-relative file or directory in deterministic filename order. It
// rejects symlinks, non-regular files, empty selections, duplicate case IDs,
// and batches exceeding 128 cases, and never echoes paths or case content.
func LoadBatch(ctx context.Context, root *os.Root, source string) ([]authorization.Case, error) {
	if root == nil || source == "" {
		return nil, authorization.ErrUnreadable()
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if dir, err := localfs.OpenDir(ctx, root, source); err == nil {
		defer dir.Close()
		before, err := dir.Stat(".")
		if err != nil {
			return nil, authorization.ErrUnreadable()
		}
		inputs, err := dirCaseInputs(ctx, dir)
		if err != nil {
			return nil, err
		}
		cases, err := loadBatchInputs(ctx, dir, inputs)
		if err != nil {
			return nil, err
		}
		current, err := localfs.OpenDir(ctx, root, source)
		if err != nil {
			return nil, batchError(ctx)
		}
		defer current.Close()
		after, afterErr := current.Stat(".")
		if afterErr != nil || !localfs.SameSnapshot(before, after) {
			return nil, authorization.ErrUnreadable()
		}
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return cases, nil
	}
	if filepath.Base(source) == ".toml" || !strings.HasSuffix(source, ".toml") {
		return nil, batchError(ctx)
	}
	return loadBatchInputs(ctx, root, []caseInput{{name: source}})
}

func dirCaseInputs(ctx context.Context, dir *os.Root) ([]caseInput, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, authorization.ErrUnreadable()
	}
	defer f.Close()
	var names []string
	for {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		entries, err := f.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, authorization.ErrUnreadable()
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".toml") && entry.Name() != ".toml" {
				names = append(names, entry.Name())
				if len(names) > maxBatchCases {
					return nil, authorization.ErrUnreadable()
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if len(names) == 0 {
		return nil, authorization.ErrUnreadable()
	}
	slices.Sort(names)
	inputs := make([]caseInput, 0, len(names))
	for _, name := range names {
		info, err := dir.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return nil, authorization.ErrUnreadable()
		}
		inputs = append(inputs, caseInput{name: name, info: info})
	}
	return inputs, nil
}

func loadBatchInputs(ctx context.Context, root *os.Root, inputs []caseInput) ([]authorization.Case, error) {
	cases := make([]authorization.Case, 0, len(inputs))
	seenIDs := make(map[string]bool, len(inputs))
	for _, input := range inputs {
		file, err := localfs.ReadFile(ctx, root, input.name, authorization.MaxCaseBytes)
		if err != nil || (input.info != nil && !localfs.SameSnapshot(input.info, file.Info)) {
			return nil, batchError(ctx)
		}
		c, err := authorization.Parse(file.Data)
		if err != nil {
			return nil, err
		}
		if seenIDs[c.ID()] {
			return nil, errors.New("duplicate authorization case identifier")
		}
		seenIDs[c.ID()] = true
		cases = append(cases, c)
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return cases, nil
}

func batchError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return authorization.ErrUnreadable()
}

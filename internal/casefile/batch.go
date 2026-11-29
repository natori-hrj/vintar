package casefile

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/natori-hrj/vintar/internal/localfs"
)

const maxBatchCases = 128

var errCaseSource = errors.New("unable to read case source safely")

type caseInput struct {
	name string
	info os.FileInfo
}

// LoadBatch reads inert TOML cases in filename order and checks the selection
// against the supplied request ceiling. It returns no cases on failure.
// Neither the selection nor the ceiling conveys execution authority.
func LoadBatch(ctx context.Context, root *os.Root, source string, maxRequests int64) ([]Case, error) {
	if source == "" || maxRequests <= 0 {
		return nil, errors.New("invalid case source or request ceiling")
	}
	if dir, err := localfs.OpenDir(ctx, root, source); err == nil {
		defer dir.Close()
		before, err := dir.Stat(".")
		if err != nil {
			return nil, errCaseSource
		}
		inputs, err := caseInputs(ctx, dir)
		if err != nil {
			return nil, err
		}
		cases, err := loadCases(ctx, dir, inputs, maxRequests)
		if err != nil {
			return nil, err
		}
		current, err := localfs.OpenDir(ctx, root, source)
		if err != nil {
			return nil, sourceError(ctx)
		}
		defer current.Close()
		after, afterErr := current.Stat(".")
		if afterErr != nil || !localfs.SameSnapshot(before, after) {
			return nil, errCaseSource
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return cases, nil
	}
	if filepath.Base(source) == ".toml" || !strings.HasSuffix(source, ".toml") {
		return nil, sourceError(ctx)
	}
	return loadCases(ctx, root, []caseInput{{name: source}}, maxRequests)
}

func caseInputs(ctx context.Context, dir *os.Root) ([]caseInput, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, errCaseSource
	}
	defer f.Close()
	var names []string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := f.ReadDir(128)
		if err != nil && err != io.EOF {
			return nil, errCaseSource
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".toml") {
				names = append(names, entry.Name())
				if len(names) > maxBatchCases {
					return nil, errors.New("too many regression cases")
				}
			}
		}
		if err == io.EOF {
			break
		}
	}
	if len(names) == 0 {
		return nil, errors.New("no regression cases found")
	}
	slices.Sort(names)
	inputs := make([]caseInput, 0, len(names))
	for _, name := range names {
		info, err := dir.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errCaseSource
		}
		inputs = append(inputs, caseInput{name, info})
	}
	return inputs, nil
}

func loadCases(ctx context.Context, root *os.Root, inputs []caseInput, maxRequests int64) ([]Case, error) {
	cases := make([]Case, 0, len(inputs))
	ids := make(map[string]struct{}, len(inputs))
	for _, input := range inputs {
		data, err := readCase(ctx, root, input)
		if err != nil {
			return nil, err
		}
		c, err := Parse(data)
		if err != nil {
			return nil, err
		}
		if _, exists := ids[c.ID]; exists {
			return nil, errors.New("duplicate regression case identifier")
		}
		ids[c.ID] = struct{}{}
		if len(cases) != 0 {
			first := cases[0]
			if c.Version != first.Version {
				return nil, errors.New("mixed case schema versions")
			}
			if c.Version == Version2 && *c.IdentityID != *first.IdentityID {
				return nil, errors.New("multiple v2 identities in one batch")
			}
		}
		if c.Limits.MaxRequests > maxRequests {
			return nil, errors.New("request ceiling cannot cover every case")
		}
		maxRequests -= c.Limits.MaxRequests
		cases = append(cases, c)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return cases, nil
}

func readCase(ctx context.Context, root *os.Root, input caseInput) ([]byte, error) {
	file, err := localfs.ReadFile(ctx, root, input.name, MaxCaseBytes)
	if err != nil || input.info != nil && !localfs.SameSnapshot(input.info, file.Info) {
		return nil, sourceError(ctx)
	}
	return file.Data, nil
}

func sourceError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errCaseSource
}

// Package caseio loads Authorization Case v1 TOML files from an opened workspace
// root using bounded, symlink-safe regular-file reads via internal/localfs.
package caseio

import (
	"context"
	"os"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/localfs"
)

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

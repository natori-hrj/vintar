package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
	"github.com/pelletier/go-toml/v2"
)

func runDiscover(ctx context.Context, root *os.Root, opts offlineOptions, stdout, stderr io.Writer) int {
	spec, err := readOfflineSpec(ctx, root, opts.spec, true)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, "invalid OpenAPI spec. Check the local file format, declarations, references, and limits.")
	}
	inventory, err := discovery.BuildInventory(spec.Data, spec.Label)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, "invalid OpenAPI spec. Check the local file format, declarations, references, and limits.")
	}
	var approved []string
	if opts.selection != "" {
		selection, err := localfs.ReadFile(ctx, root, opts.selection, maxOfflineSpecBytes)
		if err != nil {
			return offlineFailure(ctx, stderr, badInput, "Cannot read selection. Supply a bounded local TOML file.")
		}
		approved, err = parseDiscoverySelection(selection.Data)
		if err == nil {
			err = inventory.Select(approved)
		}
		if err != nil {
			return offlineFailure(ctx, stderr, badInput, err.Error())
		}
	}
	if ctx.Err() != nil {
		return diagnostic(stderr, interrupted, "discovery was interrupted")
	}
	if opts.draftsDir != "" {
		return runDiscoveryDrafts(ctx, root, opts.draftsDir, spec.Label, inventory, stdout, stderr)
	}
	report, err := json.MarshalIndent(inventory, "", "  ")
	if err == nil {
		err = localfs.PublishFile(ctx, root, opts.output, append(report, '\n'))
	}
	if ctx.Err() != nil {
		return diagnostic(stderr, interrupted, "discovery was interrupted")
	}
	if err != nil {
		return offlineFailure(ctx, stderr, operation, "Cannot publish inventory. Use a new workspace-relative output path.")
	}
	ignored := 0
	for _, operation := range inventory.Operations {
		for _, input := range operation.Inputs {
			if input.IgnoredReason != nil {
				ignored++
			}
		}
	}
	return writeText(stdout, stderr, fmt.Sprintf(
		"{\"held\": %d, \"ignored\": %d, \"operations\": %d, \"report_type\": \"discovery_summary\", \"schema_version\": 1, \"selected\": %d}\n",
		len(inventory.Held), ignored, len(inventory.Operations), len(approved),
	), 0)
}

func parseDiscoverySelection(value []byte) ([]string, error) {
	var selection map[string]any
	if !utf8.Valid(value) || toml.Unmarshal(value, &selection) != nil {
		return nil, errors.New("Invalid selection TOML. Use version = 1 and an approved list of inventory input IDs.")
	}
	_, hasVersion := selection["version"]
	_, hasApproved := selection["approved"]
	if len(selection) != 2 || !hasVersion || !hasApproved {
		return nil, errors.New("Invalid selection keys. Use only version and approved.")
	}
	version, _ := selection["version"].(int64)
	raw, ok := selection["approved"].([]any)
	if version != 1 || !ok {
		return nil, errors.New("Invalid selection schema. Set version = 1 and approved to an array of input IDs.")
	}
	selected := make([]string, 0, len(raw))
	for _, value := range raw {
		id, ok := value.(string)
		if !ok || len(id) != 38 || !strings.HasPrefix(id, "input-") || strings.Trim(id[6:], "0123456789abcdef") != "" {
			return nil, errors.New("Invalid input ID. Copy its ID from the current inventory.")
		}
		selected = append(selected, id)
	}
	return selected, nil
}

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
	"github.com/pelletier/go-toml/v2"
)

func runDiscover(ctx context.Context, root *os.Root, opts offlineOptions, stdout, stderr io.Writer) int {
	const invalid = "invalid OpenAPI spec. Check the local file format, declarations, references, and limits."
	doc, err := readDocument(ctx, root, opts.spec)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, invalid)
	}
	inventory, err := doc.Inventory(ctx)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, invalid)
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
		return runDiscoveryDrafts(ctx, root, opts.draftsDir, inventory, len(approved), stdout, stderr)
	}
	report, err := discovery.MarshalArtifact(inventory)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, err.Error())
	}
	if err := localfs.PublishFile(ctx, root, opts.output, report); err != nil {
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
	summary, _ := json.Marshal(struct {
		Held          int    `json:"held"`
		Ignored       int    `json:"ignored"`
		Operations    int    `json:"operations"`
		ReportType    string `json:"report_type"`
		SchemaVersion int    `json:"schema_version"`
		Selected      int    `json:"selected"`
	}{len(inventory.Held), ignored, len(inventory.Operations), "discovery_summary", 1, len(approved)})
	return writeText(stdout, stderr, string(summary)+"\n", 0)
}

func readDocument(ctx context.Context, root *os.Root, path string) (*discovery.Document, error) {
	input, err := localfs.ReadFile(ctx, root, path, discovery.MaxDocumentBytes)
	if err != nil {
		return nil, err
	}
	return discovery.ParseDocument(ctx, input.Data, input.Label)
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

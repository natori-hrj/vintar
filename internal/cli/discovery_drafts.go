package cli

import (
	"context"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
)

func runDiscoveryDrafts(ctx context.Context, root *os.Root, directory, source string, inventory discovery.Inventory, stdout, stderr io.Writer) int {
	var drafts []localfs.Artifact
	for _, operation := range inventory.Operations {
		for _, input := range operation.Inputs {
			if input.Selected {
				name := "case-" + strings.TrimPrefix(input.ID, "input-") + ".draft.toml"
				draft := discovery.EncodeDraft(source, operation, input)
				if len(draft) > maxDraftBytes {
					return diagnostic(stderr, badInput, "Draft exceeds 64 KiB. Shorten the declarations and retry.")
				}
				drafts = append(drafts, localfs.Artifact{Name: name, Data: draft})
			}
		}
	}
	slices.SortFunc(drafts, func(a, b localfs.Artifact) int { return strings.Compare(a.Name, b.Name) })
	if err := localfs.Publish(ctx, root, directory, drafts); err != nil {
		return offlineFailure(ctx, stderr, operation, "Cannot publish review drafts. Use a workspace-relative directory without existing draft files.")
	}
	names := make([]string, len(drafts))
	for i, draft := range drafts {
		names[i] = strconv.Quote(draft.Name)
	}
	return writeText(stdout, stderr, `{"drafts": [`+strings.Join(names, ", ")+`], "report_type": "discovery_draft_summary", "schema_version": 1}`+"\n", 0)
}

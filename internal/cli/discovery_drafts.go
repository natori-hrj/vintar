package cli

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
)

const draftBundleName = "drafts.json"

func runDiscoveryDrafts(ctx context.Context, root *os.Root, directory string, inventory discovery.Inventory, selected int, stdout, stderr io.Writer) int {
	data, err := discovery.MarshalArtifact(inventory.DraftBundle())
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, err.Error())
	}
	// Let localfs validate the original directory argument before resolving
	// any components. The entire bundle has one no-replace commit point.
	if err := localfs.Publish(ctx, root, directory, []localfs.Artifact{{Name: draftBundleName, Data: data}}); err != nil {
		return offlineFailure(ctx, stderr, operation, "Cannot publish draft bundle. Choose a workspace-relative directory without drafts.json.")
	}
	summary, _ := json.Marshal(struct {
		ReportType    string `json:"report_type"`
		SchemaVersion int    `json:"schema_version"`
		File          string `json:"file"`
		Selected      int    `json:"selected"`
	}{"discovery_draft_summary", 2, draftBundleName, selected})
	return writeText(stdout, stderr, string(summary)+"\n", 0)
}

func runDraftReview(ctx context.Context, root *os.Root, opts offlineOptions, stdout, stderr io.Writer) int {
	const failed = "Cannot read the OpenAPI spec, draft bundle, or review answers."
	doc, err := readDocument(ctx, root, opts.spec)
	if err != nil {
		return offlineInputFailure(ctx, stderr, err, failed)
	}
	bundle, err := localfs.ReadFile(ctx, root, opts.artifact, discovery.MaxArtifactBytes)
	if err != nil {
		return offlineInputFailure(ctx, stderr, err, failed)
	}
	answers, err := localfs.ReadFile(ctx, root, opts.answers, discovery.MaxDocumentBytes)
	if err != nil {
		return offlineInputFailure(ctx, stderr, err, failed)
	}
	report, err := doc.ReviewDraft(ctx, bundle.Data, opts.inputID, answers.Data)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, err.Error())
	}
	if name := filepath.Base(opts.output); name == ".json" || filepath.Ext(name) != ".json" {
		return offlineFailure(ctx, stderr, badUsage, "Review output requires a .json filename. Pass a JSON path to --output.")
	}
	if err := localfs.PublishFile(ctx, root, opts.output, report); err != nil {
		return offlineFailure(ctx, stderr, operation, "Cannot publish review. Use a new workspace-relative JSON path.")
	}
	summary, _ := json.Marshal(struct {
		ReportType    string `json:"report_type"`
		SchemaVersion int    `json:"schema_version"`
		InputID       string `json:"input_id"`
	}{"discovery_draft_review_summary", 1, opts.inputID})
	return writeText(stdout, stderr, string(summary)+"\n", 0)
}

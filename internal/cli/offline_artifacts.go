package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
)

const (
	maxOfflineSpecBytes = 1 << 20
	maxDraftBytes       = 64 << 10
	maxPostReportBytes  = 2 << 20
	maxPostReviewBytes  = 256 << 10
)

func runOffline(ctx context.Context, command string, args arguments, stdout, stderr io.Writer) int {
	if command == "vintar discover" {
		output, drafts := args.has("output"), args.has("drafts-dir")
		switch {
		case output == drafts:
			return diagnostic(stderr, 2, "Choose exactly one of --output or --drafts-dir.")
		case drafts && !args.has("selection"):
			return diagnostic(stderr, 2, "Draft export requires --selection. Supply a reviewed selection file.")
		}
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return offlineFailure(ctx, stderr, "Cannot open the workspace.")
	}
	defer root.Close()
	switch command {
	case "vintar discover":
		return runDiscover(ctx, root, args, stdout, stderr)
	case "vintar inventory-post-json":
		return runPostJSONInventory(ctx, root, args, stdout, stderr)
	default:
		return runOfflineReview(ctx, root, args, stdout, stderr, command == "vintar review-post-json")
	}
}

func readOfflineSpec(ctx context.Context, root *os.Root, path string, decodeYAML bool) (localfs.Input, error) {
	spec, err := localfs.ReadFile(ctx, root, path, maxOfflineSpecBytes)
	if err != nil {
		return spec, err
	}
	switch strings.ToLower(filepath.Ext(spec.Label)) {
	case ".yaml", ".yml":
		if decodeYAML {
			spec.Data, err = discovery.DecodeYAML(spec.Data)
		}
	case ".json":
	default:
		err = errors.New("unsupported OpenAPI file extension")
	}
	return spec, err
}

func runPostJSONInventory(ctx context.Context, root *os.Root, args arguments, stdout, stderr io.Writer) int {
	const failed = "invalid or unreadable OpenAPI spec. Check the local file format, declarations, references, and limits, then try again."
	spec, err := readOfflineSpec(ctx, root, args.value("spec"), false)
	if err != nil {
		return offlineFailure(ctx, stderr, failed)
	}
	report, summary, err := discovery.BuildPostJSONInventoryContext(ctx, spec.Data, spec.Label)
	switch {
	case errors.Is(err, discovery.ErrPostArtifactSize):
		return offlineFailure(ctx, stderr, "The POST JSON inventory exceeds the report size limit. Split the OpenAPI spec into smaller specs and run the inventory for each.")
	case errors.Is(err, discovery.ErrPostDefinitionLimit):
		return offlineFailure(ctx, stderr, err.Error())
	case err != nil:
		return offlineFailure(ctx, stderr, failed)
	}
	if err := localfs.PublishFile(ctx, root, args.value("output"), report); err != nil {
		return offlineFailure(ctx, stderr, "Cannot publish the POST JSON inventory. Use a new workspace-relative output path.")
	}
	return writeText(stdout, stderr, strings.TrimSuffix(summary, "\n")+"\n", 0)
}

func runOfflineReview(ctx context.Context, root *os.Root, args arguments, stdout, stderr io.Writer, post bool) int {
	pathArg, reportType, idKey := "draft", "discovery_draft_review_summary", "input_id"
	failed := "cannot complete offline review. Check the local spec, draft, answers, and writable output path."
	artifactLimit, answerLimit := int64(maxDraftBytes), int64(maxOfflineSpecBytes)
	if post {
		pathArg, reportType, idKey = "inventory", "post_json_discovery_review_summary", "candidate_id"
		failed = "cannot complete offline POST JSON review. Check the local spec, current inventory, answers, and writable output path."
		artifactLimit, answerLimit = maxPostReportBytes, maxPostReviewBytes
	}
	spec, err := readOfflineSpec(ctx, root, args.value("spec"), !post)
	if err != nil {
		return offlineFailure(ctx, stderr, failed)
	}
	artifact, err := localfs.ReadFile(ctx, root, args.value(pathArg), artifactLimit)
	if err != nil {
		return offlineFailure(ctx, stderr, failed)
	}
	answers, err := localfs.ReadFile(ctx, root, args.value("answers"), answerLimit)
	if err != nil {
		return offlineFailure(ctx, stderr, failed)
	}

	var report []byte
	var id string
	if post {
		report, id, err = discovery.BuildPostJSONReviewContext(ctx, spec.Data, spec.Label, artifact.Data, answers.Data)
	} else {
		report, id, err = discovery.BuildDraftReview(spec.Data, spec.Label, artifact.Data, answers.Data)
	}
	if errors.Is(err, discovery.ErrPostArtifactSize) {
		return offlineFailure(ctx, stderr, "POST JSON review exceeds its size limit. Shorten non-secret environment metadata.")
	}
	if err != nil {
		return offlineFailure(ctx, stderr, err.Error())
	}
	output := args.value("output")
	if name := filepath.Base(output); name == ".json" || filepath.Ext(name) != ".json" {
		return offlineFailure(ctx, stderr, "Review output requires a .json filename. Pass a JSON path to --output.")
	}
	if err := localfs.PublishFile(ctx, root, output, report); err != nil {
		return offlineFailure(ctx, stderr, "Cannot publish review. Use a new workspace-relative JSON path.")
	}
	summary, _ := json.Marshal(map[string]any{
		"schema_version": 1, "report_type": reportType, idKey: id,
	})
	return writeText(stdout, stderr, string(summary)+"\n", 0)
}

func offlineFailure(ctx context.Context, stderr io.Writer, message string) int {
	if ctx.Err() != nil {
		return diagnostic(stderr, 130, "offline operation interrupted")
	}
	return diagnostic(stderr, 2, message)
}

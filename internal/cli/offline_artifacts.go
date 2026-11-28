package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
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

type offlineOptions struct {
	spec, selection, output, draftsDir string
	artifact, answers                  string
}

func runOffline(i invocation, args []string) int {
	var opts offlineOptions
	fs := i.flags()
	fs.StringVar(&opts.spec, "spec", "", "Workspace-relative OpenAPI JSON or YAML (required).")
	fs.StringVar(&opts.output, "output", "", "New workspace-relative output file.")
	command := i.command.name
	switch command {
	case "discover":
		fs.StringVar(&opts.selection, "selection", "", "TOML selection (required with -drafts-dir).")
		fs.StringVar(&opts.draftsDir, "drafts-dir", "", "Draft directory; mutually exclusive with -output.")
	case "review-draft":
		fs.StringVar(&opts.artifact, "draft", "", "Discovery draft (required).")
		fs.StringVar(&opts.answers, "answers", "", "JSON review answers (required).")
	case "review-post-json":
		fs.StringVar(&opts.artifact, "inventory", "", "POST JSON inventory (required).")
		fs.StringVar(&opts.answers, "answers", "", "JSON review answers (required).")
	}
	if code, stop := i.parse(fs, args, 0); stop {
		return code
	}
	empty := false
	fs.Visit(func(option *flag.Flag) { empty = empty || option.Value.String() == "" })
	if empty {
		return diagnostic(i.stderr, badUsage, "file and directory options cannot be empty")
	}
	if opts.spec == "" {
		return diagnostic(i.stderr, badUsage, "-spec is required")
	}
	switch command {
	case "discover":
		output, drafts := opts.output != "", opts.draftsDir != ""
		switch {
		case output == drafts:
			return diagnostic(i.stderr, badUsage, "Choose exactly one of --output or --drafts-dir.")
		case drafts && opts.selection == "":
			return diagnostic(i.stderr, badUsage, "Draft export requires --selection. Supply a reviewed selection file.")
		}
	case "inventory-post-json":
		if opts.output == "" {
			return diagnostic(i.stderr, badUsage, "-output is required")
		}
	default:
		if opts.output == "" || opts.artifact == "" || opts.answers == "" {
			return diagnostic(i.stderr, badUsage, "review input and output flags are required; see --help")
		}
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, operation, "Cannot open the workspace.")
	}
	defer root.Close()
	switch command {
	case "discover":
		return runDiscover(i.ctx, root, opts, i.stdout, i.stderr)
	case "inventory-post-json":
		return runPostJSONInventory(i.ctx, root, opts, i.stdout, i.stderr)
	default:
		return runOfflineReview(i.ctx, root, opts, i.stdout, i.stderr, command == "review-post-json")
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

func runPostJSONInventory(ctx context.Context, root *os.Root, opts offlineOptions, stdout, stderr io.Writer) int {
	const failed = "invalid or unreadable OpenAPI spec. Check the local file format, declarations, references, and limits, then try again."
	spec, err := readOfflineSpec(ctx, root, opts.spec, false)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, failed)
	}
	report, summary, err := discovery.BuildPostJSONInventoryContext(ctx, spec.Data, spec.Label)
	switch {
	case errors.Is(err, discovery.ErrPostArtifactSize):
		return offlineFailure(ctx, stderr, badInput, "The POST JSON inventory exceeds the report size limit. Split the OpenAPI spec into smaller specs and run the inventory for each.")
	case errors.Is(err, discovery.ErrPostDefinitionLimit):
		return offlineFailure(ctx, stderr, badInput, err.Error())
	case err != nil:
		return offlineFailure(ctx, stderr, badInput, failed)
	}
	if err := localfs.PublishFile(ctx, root, opts.output, report); err != nil {
		return offlineFailure(ctx, stderr, operation, "Cannot publish the POST JSON inventory. Use a new workspace-relative output path.")
	}
	return writeText(stdout, stderr, strings.TrimSuffix(summary, "\n")+"\n", 0)
}

func runOfflineReview(ctx context.Context, root *os.Root, opts offlineOptions, stdout, stderr io.Writer, post bool) int {
	reportType, idKey := "discovery_draft_review_summary", "input_id"
	failed := "cannot complete offline review. Check the local spec, draft, answers, and writable output path."
	artifactLimit, answerLimit := int64(maxDraftBytes), int64(maxOfflineSpecBytes)
	if post {
		reportType, idKey = "post_json_discovery_review_summary", "candidate_id"
		failed = "cannot complete offline POST JSON review. Check the local spec, current inventory, answers, and writable output path."
		artifactLimit, answerLimit = maxPostReportBytes, maxPostReviewBytes
	}
	spec, err := readOfflineSpec(ctx, root, opts.spec, !post)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, failed)
	}
	artifact, err := localfs.ReadFile(ctx, root, opts.artifact, artifactLimit)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, failed)
	}
	answers, err := localfs.ReadFile(ctx, root, opts.answers, answerLimit)
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, failed)
	}

	var report []byte
	var id string
	if post {
		report, id, err = discovery.BuildPostJSONReviewContext(ctx, spec.Data, spec.Label, artifact.Data, answers.Data)
	} else {
		report, id, err = discovery.BuildDraftReview(spec.Data, spec.Label, artifact.Data, answers.Data)
	}
	if errors.Is(err, discovery.ErrPostArtifactSize) {
		return offlineFailure(ctx, stderr, badInput, "POST JSON review exceeds its size limit. Shorten non-secret environment metadata.")
	}
	if err != nil {
		return offlineFailure(ctx, stderr, badInput, err.Error())
	}
	output := opts.output
	if name := filepath.Base(output); name == ".json" || filepath.Ext(name) != ".json" {
		return offlineFailure(ctx, stderr, badUsage, "Review output requires a .json filename. Pass a JSON path to --output.")
	}
	if err := localfs.PublishFile(ctx, root, output, report); err != nil {
		return offlineFailure(ctx, stderr, operation, "Cannot publish review. Use a new workspace-relative JSON path.")
	}
	summary, _ := json.Marshal(map[string]any{
		"schema_version": 1, "report_type": reportType, idKey: id,
	})
	return writeText(stdout, stderr, string(summary)+"\n", 0)
}

func offlineFailure(ctx context.Context, stderr io.Writer, category failure, message string) int {
	if ctx.Err() != nil {
		return diagnostic(stderr, interrupted, "offline operation interrupted")
	}
	return diagnostic(stderr, category, message)
}

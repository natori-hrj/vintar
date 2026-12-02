package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
)

type sqliGenerateOptions struct {
	spec, draft, inventory, answers, review, config, outputDir string
}

type sqliGenerateSummary struct {
	SchemaVersion int                       `json:"schema_version"`
	ReportType    string                    `json:"report_type"`
	InputID       string                    `json:"input_id,omitempty"`
	CandidateID   string                    `json:"candidate_id,omitempty"`
	Profile       string                    `json:"profile"`
	ReviewSHA256  string                    `json:"review_sha256"`
	ManifestFile  string                    `json:"manifest_file"`
	CaseCount     int                       `json:"case_count"`
	TotalRequests int64                     `json:"total_requests"`
	Cases         []sqliGenerateSummaryCase `json:"cases"`
}

type sqliGenerateSummaryCase struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	File        string `json:"file"`
	SHA256      string `json:"sha256"`
	MaxRequests int64  `json:"max_requests"`
}

func runSQLIGenerate(i invocation, args []string) int {
	var opts sqliGenerateOptions
	fs := i.flags()
	sqliGenerateFlags(fs, &opts)
	if code, stop := i.parse(fs, args, 0); stop {
		return code
	}
	empty := false
	fs.Visit(func(option *flag.Flag) { empty = empty || option.Value.String() == "" })
	if empty {
		return diagnostic(i.stderr, badUsage, "file and directory options cannot be empty")
	}
	hasDraft := opts.draft != ""
	hasInventory := opts.inventory != ""
	if hasDraft == hasInventory {
		return diagnostic(i.stderr, badUsage, "choose exactly one of --draft (GET/query) or --inventory (POST JSON)")
	}
	missing := opts.spec == "" || opts.answers == "" ||
		opts.review == "" || opts.config == "" || opts.outputDir == ""
	if missing {
		return diagnostic(i.stderr, badUsage, "--spec, --draft or --inventory, --answers, --review, --config, and --output-dir are required")
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, operation, "Cannot open the workspace.")
	}
	defer root.Close()
	return sqliGenerateFiles(i, root, opts)
}

func sqliGenerateFlags(fs *flag.FlagSet, opts *sqliGenerateOptions) {
	fs.StringVar(&opts.spec, "spec", "", "Workspace-relative OpenAPI JSON or YAML (required).")
	fs.StringVar(&opts.draft, "draft", "", "Reviewed GET discovery draft bundle JSON (mutually exclusive with --inventory).")
	fs.StringVar(&opts.inventory, "inventory", "", "Reviewed POST JSON inventory v2 JSON (mutually exclusive with --draft).")
	fs.StringVar(&opts.answers, "answers", "", "Review answers JSON (required).")
	fs.StringVar(&opts.review, "review", "", "Current review-draft or review-post-json JSON output (required).")
	fs.StringVar(&opts.config, "config", "", "Generation TOML config (required).")
	fs.StringVar(&opts.outputDir, "output-dir", "", "New or identical workspace-relative output directory (required).")
}

func sqliGenerateFiles(i invocation, root *os.Root, opts sqliGenerateOptions) int {
	const invalidInputs = "cannot generate SQLi cases. Check the current local inputs and try again."
	inputs := make([]localfs.Input, 5)
	spec, err := readOfflineSpec(i.ctx, root, opts.spec)
	if err != nil {
		return offlineInputFailure(i.ctx, i.stderr, err, invalidInputs)
	}
	inputs[0] = spec
	isPost := opts.inventory != ""
	var paths []string
	var limits []int64
	if isPost {
		paths = []string{opts.inventory, opts.answers, opts.review, opts.config}
		limits = []int64{maxPostReportBytes, maxPostReviewBytes, maxPostReviewBytes, casefile.MaxCaseBytes}
	} else {
		paths = []string{opts.draft, opts.answers, opts.review, opts.config}
		limits = []int64{discovery.MaxArtifactBytes, discovery.MaxArtifactBytes, discovery.MaxArtifactBytes, casefile.MaxCaseBytes}
	}
	for index, path := range paths {
		inputs[index+1], err = localfs.ReadFile(i.ctx, root, path, limits[index])
		if err != nil {
			return offlineInputFailure(i.ctx, i.stderr, err, invalidInputs)
		}
	}

	outputLabel, err := localfs.FileLabel(opts.outputDir)
	if err != nil {
		return sqliGeneratePublishFailure(i, err)
	}
	for _, input := range inputs {
		if pathOverlaps(outputLabel, input.Label) {
			return offlineFailure(i.ctx, i.stderr, badInput, "Output directory must be separate from every input path. Choose a different --output-dir path.")
		}
	}

	var result discovery.GeneratedCaseSet
	if isPost {
		result, err = discovery.GeneratePostJSONCases(i.ctx, spec.Data, spec.Label, inputs[1].Data, inputs[2].Data, inputs[3].Data, inputs[4].Data)
		if err != nil {
			return offlineFailure(i.ctx, i.stderr, badInput, err.Error())
		}
	} else {
		doc, err := discovery.ParseDocument(i.ctx, spec.Data, spec.Label)
		if err != nil {
			return offlineFailure(i.ctx, i.stderr, badInput, invalidInputs)
		}
		result, err = doc.GenerateGetQueryCases(i.ctx, inputs[1].Data, inputs[2].Data, inputs[3].Data, inputs[4].Data)
		if err != nil {
			return offlineFailure(i.ctx, i.stderr, badInput, err.Error())
		}
	}

	artifacts := make([]localfs.Artifact, 0, len(result.Cases)+1)
	artifacts = append(artifacts, localfs.Artifact{Name: result.ManifestFile, Data: result.Manifest})
	summaryCases := make([]sqliGenerateSummaryCase, 0, len(result.Cases))
	var totalRequests int64
	for _, c := range result.Cases {
		parsed, err := casefile.Parse(c.Content)
		if err != nil || parsed.Version != casefile.Version2 || parsed.ID != c.ID {
			return offlineFailure(i.ctx, i.stderr, badInput, "Generated case failed Schema v2 validation. Check the target, profile, checks, and inputs in --config.")
		}
		artifacts = append(artifacts, localfs.Artifact{Name: c.File, Data: c.Content})
		totalRequests += parsed.Limits.MaxRequests
		summaryCases = append(summaryCases, sqliGenerateSummaryCase{
			ID:          c.ID,
			Type:        string(c.Type),
			File:        c.File,
			SHA256:      c.SHA256,
			MaxRequests: parsed.Limits.MaxRequests,
		})
	}

	if err := localfs.PublishDirOrReuse(i.ctx, root, opts.outputDir, artifacts); err != nil {
		return sqliGeneratePublishFailure(i, err)
	}

	summary, err := json.Marshal(sqliGenerateSummary{
		SchemaVersion: 1,
		ReportType:    "sqli_case_generation_summary",
		InputID:       result.InputID,
		CandidateID:   result.CandidateID,
		Profile:       result.ProfileID,
		ReviewSHA256:  result.ReviewSHA256,
		ManifestFile:  result.ManifestFile,
		CaseCount:     len(summaryCases),
		TotalRequests: totalRequests,
		Cases:         summaryCases,
	})
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, operation, "Could not encode generation summary.")
	}
	return writeText(i.stdout, i.stderr, string(summary)+"\n", 0)
}

func pathOverlaps(dirLabel, fileLabel string) bool {
	return dirLabel == fileLabel ||
		strings.HasPrefix(fileLabel, dirLabel+"/") ||
		strings.HasPrefix(dirLabel, fileLabel+"/")
}

func sqliGeneratePublishFailure(i invocation, err error) int {
	message := "Cannot safely publish or reuse the output directory. Check --output-dir, or retry after a concurrent publication finishes."
	if errors.Is(err, os.ErrExist) {
		message = "Output directory already exists with different content. Move it or choose a different --output-dir path."
	}
	return offlineFailure(i.ctx, i.stderr, operation, message)
}

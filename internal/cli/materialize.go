package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/discovery"
	"github.com/natori-hrj/vintar/internal/localfs"
)

type materializeOptions struct {
	spec, draft, answers, review, config, output string
}

func runMaterializeCase(i invocation, args []string) int {
	var opts materializeOptions
	fs := i.flags()
	materializeFlags(fs, &opts)
	if code, stop := i.parse(fs, args, 0); stop {
		return code
	}
	missing := opts.spec == "" || opts.draft == "" || opts.answers == "" || opts.review == "" || opts.config == "" || opts.output == ""
	if missing {
		return diagnostic(i.stderr, badUsage, "-spec, -draft, -answers, -review, -config, and -output are required")
	}
	if name := filepath.Base(opts.output); name == ".toml" || filepath.Ext(name) != ".toml" {
		return diagnostic(i.stderr, badUsage, "Case output requires a .toml filename. Pass a TOML path to --output.")
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, operation, "Cannot open the workspace.")
	}
	defer root.Close()
	return materializeCaseFiles(i, root, opts)
}

func materializeFlags(fs *flag.FlagSet, opts *materializeOptions) {
	fs.StringVar(&opts.spec, "spec", "", "Workspace-relative OpenAPI JSON or YAML (required).")
	fs.StringVar(&opts.draft, "draft", "", "Reviewed discovery draft bundle JSON (required).")
	fs.StringVar(&opts.answers, "answers", "", "Review answers JSON (required).")
	fs.StringVar(&opts.review, "review", "", "Current review-draft JSON output (required).")
	fs.StringVar(&opts.config, "config", "", "Materialization TOML config (required).")
	fs.StringVar(&opts.output, "output", "", "New or identical workspace-relative .toml case file (required).")
}

func materializeCaseFiles(i invocation, root *os.Root, opts materializeOptions) int {
	inputs := make([]localfs.Input, 5)
	paths := []string{opts.draft, opts.answers, opts.review, opts.config}
	spec, err := readOfflineSpec(i.ctx, root, opts.spec)
	if err != nil {
		return offlineInputFailure(i.ctx, i.stderr, err, "cannot materialize the case. Check the current local inputs and try again.")
	}
	inputs[0] = spec
	limits := []int64{discovery.MaxArtifactBytes, discovery.MaxArtifactBytes, discovery.MaxArtifactBytes, casefile.MaxCaseBytes}
	for index, path := range paths {
		inputs[index+1], err = localfs.ReadFile(i.ctx, root, path, limits[index])
		if err != nil {
			return offlineInputFailure(i.ctx, i.stderr, err, "cannot materialize the case. Check the current local inputs and try again.")
		}
	}
	outputLabel, err := localfs.FileLabel(opts.output)
	if err != nil {
		return materializePublishFailure(i, err)
	}
	for _, input := range inputs {
		if outputLabel == input.Label {
			return offlineFailure(i.ctx, i.stderr, badInput, "Case output must be separate from every input path. Choose a different --output path.")
		}
	}
	doc, err := discovery.ParseDocument(i.ctx, spec.Data, spec.Label)
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, badInput, "cannot materialize the case. Check the current local inputs and try again.")
	}
	result, err := doc.MaterializeCase(i.ctx, inputs[1].Data, inputs[2].Data, inputs[3].Data, inputs[4].Data)
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, badInput, err.Error())
	}
	parsed, err := casefile.Parse(result.Content)
	if err != nil || parsed.Version != casefile.Version1 || parsed.ID != result.CaseID {
		return offlineFailure(i.ctx, i.stderr, badInput, "Generated case failed Schema v1 validation. Check the target, injection, probes, and limits in --config.")
	}
	if err := localfs.PublishFileOrReuse(i.ctx, root, opts.output, result.Content); err != nil {
		return materializePublishFailure(i, err)
	}
	summary, _ := json.Marshal(map[string]any{
		"schema_version": 1,
		"report_type":    "regression_case_materialization_summary",
		"case_id":        result.CaseID,
		"confirmation": func() string {
			if result.ConfirmationConfigured {
				return "configured"
			}
			return "not configured"
		}(),
		"max_requests": result.MaxRequests,
	})
	return writeText(i.stdout, i.stderr, string(summary)+"\n", 0)
}

func materializePublishFailure(i invocation, err error) int {
	message := "Cannot safely publish or reuse the case. Check --output, or retry after a concurrent publication finishes."
	if errors.Is(err, os.ErrExist) {
		message = "Case output already has different content. Move it or choose a different --output path."
	}
	return offlineFailure(i.ctx, i.stderr, operation, message)
}

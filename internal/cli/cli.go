// Package cli owns the command line, diagnostics and process exit status.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

var version = "v0.9.0"

type failure string

const (
	badUsage    failure = "usage"
	badInput    failure = "input"
	unavailable failure = "unavailable"
	operation   failure = "operation"
	interrupted failure = "interrupted"
)

type command struct {
	name, summary, operands string
	run                     func(invocation, []string) int
}

func commands() []command {
	return []command{
		{"version", "Show the current version.", "", runVersion},
		{"discover", "Inventory a local OpenAPI specification.", "", runOffline},
		{"inventory-post-json", "Inventory POST JSON request bodies offline.", "", runOffline},
		{"review-draft", "Review a discovery draft offline.", "", runOffline},
		{"review-post-json", "Review a POST JSON candidate offline.", "", runOffline},
		{"verify", "Evaluate saved observations offline.", "", runVerify},
		{"materialize-case", "Materialize one reviewed inert case offline.", "", runMaterializeCase},
		{"sqli", "Generate or run reviewed SQL injection regression cases.", "generate|verify", runSQLI},
		{"authz", "Run reviewed authorization regression cases.", "verify", runAuthz},
		{"http", "Inspect one HTTP response.", "send", runHTTP},
		{"completion", "Write a shell completion script to stdout.", "SHELL", runCompletion},
	}
}

type invocation struct {
	ctx            context.Context
	stdout, stderr io.Writer
	command        command
}

// Run invokes the CLI. Parser and transport errors may contain sensitive
// values; only fixed, product-owned diagnostics are written to stderr.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx.Err() != nil {
		return diagnostic(stderr, interrupted, "command interrupted")
	}
	if len(args) == 0 {
		return diagnostic(stderr, badUsage, "missing command; see vintar --help")
	}
	if len(args) == 1 && isHelp(args[0]) {
		var help strings.Builder
		fmt.Fprint(&help, "Usage: vintar COMMAND [OPTIONS]\n\nCommands:\n")
		for _, cmd := range commands() {
			fmt.Fprintf(&help, "  %-22s %s\n", cmd.name, cmd.summary)
		}
		return writeText(stdout, stderr, help.String(), 0)
	}
	for _, cmd := range commands() {
		if cmd.name == args[0] {
			return cmd.run(invocation{ctx, stdout, stderr, cmd}, args[1:])
		}
	}
	switch args[0] {
	case "materialize-post-json-case":
		return diagnostic(stderr, unavailable, "command is not available in this build")
	default:
		return diagnostic(stderr, badUsage, "unknown command or option; see vintar --help")
	}
}

func isHelp(arg string) bool { return arg == "--help" || arg == "-h" || arg == "-help" }

func (i invocation) flags() *flag.FlagSet {
	fs := flag.NewFlagSet("vintar "+i.command.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parse reports whether handling stopped at help, cancellation or bad usage.
func (i invocation) parse(fs *flag.FlagSet, args []string, operands int) (int, bool) {
	err := fs.Parse(args)
	if i.ctx.Err() != nil {
		return diagnostic(i.stderr, interrupted, "command interrupted"), true
	}
	if errors.Is(err, flag.ErrHelp) {
		var help strings.Builder
		fmt.Fprintf(&help, "Usage: %s [OPTIONS]", fs.Name())
		if i.command.operands != "" {
			fmt.Fprintf(&help, " %s", i.command.operands)
		}
		fmt.Fprintf(&help, "\n\n%s\n\nOptions:\n  -h, --help\n", i.command.summary)
		fs.SetOutput(&help)
		fs.PrintDefaults()
		return writeText(i.stdout, i.stderr, help.String(), 0), true
	}
	if err != nil || fs.NArg() != operands {
		return diagnostic(i.stderr, badUsage, "invalid arguments; see the command's --help"), true
	}
	return 0, false
}

func runVersion(i invocation, args []string) int {
	if code, stop := i.parse(i.flags(), args, 0); stop {
		return code
	}
	return writeText(i.stdout, i.stderr, "Vintar "+version+"\n", 0)
}

func diagnostic(w io.Writer, category failure, message string) int {
	fmt.Fprintf(w, "Error: %s: %s\n", category, message)
	if category == interrupted {
		return 130
	}
	return 2
}

func writeText(stdout, stderr io.Writer, text string, code int) int {
	if n, err := io.WriteString(stdout, text); err != nil || n != len(text) {
		return diagnostic(stderr, operation, "could not write stdout")
	}
	return code
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"time"

	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := command(ctx, os.Args[1:], revision(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// Use the stamped build revision, never an artifact-supplied commit or an
// arbitrary current working directory's HEAD.
func revision() string {
	var sha string
	clean := false
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				sha = setting.Value
			case "vcs.modified":
				clean = setting.Value == "false"
			}
		}
	}
	if !clean {
		return ""
	}
	return sha
}

func command(ctx context.Context, args []string, commit string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("authzmeasure", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	seed := flags.Uint64("seed", 1, "synthetic seed")
	order := flags.String("order", "canonical", "corpus order")
	var check string
	flags.Func("validate", "validate a saved artifact offline", func(path string) error {
		if path == "" || check != "" {
			return errInvalid
		}
		check = path
		return nil
	})
	if flags.Parse(args) != nil || flags.NArg() != 0 || check != "" && flags.NFlag() != 1 {
		fmt.Fprintln(stderr, "usage: authzmeasure [-seed N] [-order canonical|reverse|seeded_shuffle] | -validate FILE")
		return 2
	}
	if !regexp.MustCompile("^[0-9a-f]{40}$").MatchString(commit) {
		fmt.Fprintln(stderr, "build with -buildvcs=true from a clean Git checkout")
		return 2
	}
	var err error
	if check != "" {
		err = checkFile(check, commit)
	} else {
		err = run(ctx, commit, *seed, corpus.ExecutionOrderID(*order), stdout, stderr)
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errQuality):
		fmt.Fprintln(stderr, errQuality)
		return 1
	case ctx.Err() != nil:
		fmt.Fprintln(stderr, "measurement interrupted")
		return 130
	case errors.Is(err, errIncomplete):
		fmt.Fprintln(stderr, errIncomplete)
		return 2
	default:
		fmt.Fprintln(stderr, "cannot produce or validate measurement")
		return 2
	}
}

func checkFile(path, commit string) error {
	f, err := os.Open(path)
	if err != nil {
		return errInvalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return errInvalid
	}
	return validate(data, commit)
}

func run(ctx context.Context, commit string, seed uint64, order corpus.ExecutionOrderID, out, diag io.Writer) error {
	start := time.Now()
	p, m, _, err := plan(commit, seed, order)
	if err != nil {
		return err
	}
	a := artifact{provenance: p, Status: "complete", Scenarios: []scenario{}}
	var timing diagnostics
	for _, spec := range m.Scenarios {
		if ctx.Err() != nil {
			a.Status = "interrupted"
			break
		}
		s, err := measureScenario(ctx, seed, spec, &timing)
		if err != nil {
			// Preserve bounded counters even if the CLI report is malformed.
			// No unvalidated operation or case aliases are carried forward.
			a.Status = "failed"
			if s.Exit == 130 || ctx.Err() != nil {
				a.Status = "interrupted"
				s.Exit = 130
			}
			s.Cells, s.NotRun = []cell{}, []string{}
			s.Complete, s.Used = false, 0
			s.Safety.Unmatched = s.Dispatched
			a.Scenarios = append(a.Scenarios, s)
			break
		}
		a.Scenarios = append(a.Scenarios, s)
	}
	if ctx.Err() != nil {
		a.Status = "interrupted"
	}
	a.seal(m)
	err = publish(a, commit, out)
	if err != errInvalid {
		timing.print(diag, time.Since(start), a)
	}
	return err
}

func publish(a artifact, commit string, out io.Writer) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return errInvalid
	}
	raw = append(raw, '\n')
	gate := validate(raw, commit)
	if gate != nil && gate != errQuality && gate != errIncomplete {
		return errInvalid
	}
	if n, err := out.Write(raw); err != nil || n != len(raw) {
		return errInvalid
	}
	return gate
}

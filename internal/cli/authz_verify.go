package cli

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization/caseio"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/report"
)

func runAuthz(i invocation, args []string) int {
	const help = "Usage: vintar authz COMMAND [OPTIONS]\n\nCommands:\n  verify    Execute reviewed authorization cases against an authorized loopback target.\n"
	if len(args) == 1 && isHelp(args[0]) {
		return writeText(i.stdout, i.stderr, help, 0)
	}
	if len(args) == 0 {
		return diagnostic(i.stderr, badUsage, "expected authz verify; see vintar authz --help")
	}
	switch args[0] {
	case "verify":
		i.command = command{name: "authz verify", summary: "Execute reviewed authorization cases against an authorized loopback target."}
		return runAuthzVerify(i, args[1:])
	default:
		return diagnostic(i.stderr, badUsage, "expected authz verify; see vintar authz --help")
	}
}

func runAuthzVerify(i invocation, args []string) int {
	var casesPath string
	var authorized bool
	var pretty bool

	fs := i.flags()
	fs.StringVar(&casesPath, "cases", "", "Workspace-relative reviewed authorization case file or directory (required).")
	fs.BoolVar(&authorized, "authorized", false, "Confirm authorization to execute the reviewed cases.")
	fs.BoolVar(&pretty, "pretty", false, "Indent the JSON report.")
	if code, stop := i.parse(fs, args, 0); stop {
		return code
	}
	if casesPath == "" || !authorized {
		return diagnostic(i.stderr, badUsage, "--cases and --authorized are required.")
	}

	targetRaw, _ := os.LookupEnv("VINTAR_TARGET_ORIGIN")
	target, err := execution.ParseLoopbackOrigin(targetRaw)
	if err != nil {
		return diagnostic(i.stderr, badInput, "target origin must be exact IPv4 or IPv6 loopback")
	}

	policy, err := execution.LoadAuthorizationPolicy(os.LookupEnv)
	if err != nil {
		return diagnostic(i.stderr, badInput, "trusted authorization policy is invalid")
	}

	root, err := os.OpenRoot(".")
	if err != nil {
		return activeFailure(i, "cannot open the workspace")
	}
	defer root.Close()

	cases, err := caseio.LoadBatch(i.ctx, root, casesPath)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(i.ctx.Err(), context.Canceled) {
			return diagnostic(i.stderr, interrupted, "command interrupted")
		}
		return diagnostic(i.stderr, badInput, "cannot load the selected authorization cases")
	}

	planned := make([]string, len(cases))
	for n, c := range cases {
		planned[n] = c.ID()
		for _, op := range c.Operations() {
			opOrigin, opErr := execution.ParseLoopbackOrigin(op.Request().AllowedOrigin())
			if opErr != nil || opOrigin != target {
				return diagnostic(i.stderr, badInput, "selected cases do not bind to the target")
			}
		}
	}

	executed, err := execution.RunAuthorizationBatch(i.ctx, cases, policy, time.Now().UTC(), os.LookupEnv)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(i.ctx.Err(), context.Canceled) {
			return diagnostic(i.stderr, interrupted, "command interrupted")
		}
		if code, ok := execution.AuthzCodeOf(err); ok {
			switch code {
			case execution.AuthzCodeAuthMaterialExpired, execution.AuthzCodeAuthMaterialUnavailable:
				return diagnostic(i.stderr, badInput, "authorization credentials are unavailable or expired")
			case execution.AuthzCodeRequestBudgetInsufficient:
				return diagnostic(i.stderr, badInput, "aggregate request limit exceeds trusted policy")
			default:
				return diagnostic(i.stderr, badInput, "trusted policy does not authorize the selected cases")
			}
		}
		return activeFailure(i, "authorization execution failed")
	}

	data, exit, err := report.MarshalAuthorizationReport(planned, executed, pretty)
	if err != nil {
		return activeFailure(i, "cannot construct the authorization report")
	}
	return writeText(i.stdout, i.stderr, string(data), exit)
}

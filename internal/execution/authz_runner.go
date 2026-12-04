package execution

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution/internal/httpio"
)

// RunAuthorizationCase runs one fully approved Authorization Case v1
// sequentially using isolated per-identity execution contexts. Each identity's
// positive controls execute before its other cells; a failed positive control
// prevents that identity's deny cells from being sent and gates its allow cells.
// Response bodies are discarded immediately after assertion evaluation.
func RunAuthorizationCase(
	ctx context.Context,
	c authorization.Case,
	p *AuthorizationPolicy,
	now time.Time,
	lookup func(string) (string, bool),
	opts ...AuthorizationClientOptions,
) (authorization.RunResult, error) {
	if ctx == nil {
		return authorization.RunResult{}, errors.New("authorization run context is required")
	}
	exec, err := NewAuthorizationExecution(c, p, now, lookup, opts...)
	if err != nil {
		return authorization.RunResult{}, err
	}
	defer exec.Close()

	return runWithAuthorizationExecution(ctx, c, exec)
}

func runWithAuthorizationExecution(
	ctx context.Context,
	c authorization.Case,
	exec *AuthorizationExecution,
) (authorization.RunResult, error) {
	ops := orderedAuthzOperations(c)
	results := make([]authorization.OperationResult, 0, len(ops))
	failedControls := make(map[string]bool)
	var stopReason authorization.Reason

	for _, op := range ops {
		if stopReason != "" {
			res, err := authorization.NewOperationResult(op, stopReason)
			if err != nil {
				return authorization.RunResult{}, err
			}
			results = append(results, res)
			continue
		}
		if op.Expected() == authorization.ExpectDeny && failedControls[op.IdentityID()] {
			res, err := authorization.NewOperationResult(op, authorization.ReasonPositiveControlFailed)
			if err != nil {
				return authorization.RunResult{}, err
			}
			results = append(results, res)
			continue
		}

		reason, fatalStop, err := executeAuthzOperation(ctx, exec, op)
		if err != nil {
			return authorization.RunResult{}, err
		}
		if fatalStop != "" {
			stopReason = fatalStop
			res, err := authorization.NewOperationResult(op, stopReason)
			if err != nil {
				return authorization.RunResult{}, err
			}
			results = append(results, res)
			continue
		}

		if op.Control() == authorization.ControlPositive && reason != authorization.ReasonDeclaredAllowObservedSuccess {
			failedControls[op.IdentityID()] = true
			reason = authorization.ReasonPositiveControlFailed
		} else if op.Expected() == authorization.ExpectAllow && failedControls[op.IdentityID()] && reason != authorization.ReasonDeclaredAllowObservedSuccess {
			reason = authorization.ReasonPositiveControlFailed
		}

		res, err := authorization.NewOperationResult(op, reason)
		if err != nil {
			return authorization.RunResult{}, err
		}
		results = append(results, res)
	}

	return authorization.NewRunResult(c.ID(), results, exec.RequestsUsed()), nil
}

func orderedAuthzOperations(c authorization.Case) []authorization.Operation {
	ops := c.Operations()
	slices.SortStableFunc(ops, func(a, b authorization.Operation) int {
		if v := cmp.Compare(a.IdentityID(), b.IdentityID()); v != 0 {
			return v
		}
		aRank := 1
		if a.Control() == authorization.ControlPositive {
			aRank = 0
		}
		bRank := 1
		if b.Control() == authorization.ControlPositive {
			bRank = 0
		}
		if v := cmp.Compare(aRank, bRank); v != 0 {
			return v
		}
		ao, bo := a.Request().Origin(), b.Request().Origin()
		if v := cmp.Compare(ao.Scheme, bo.Scheme); v != 0 {
			return v
		}
		if v := cmp.Compare(ao.Host, bo.Host); v != 0 {
			return v
		}
		if v := cmp.Compare(ao.Port, bo.Port); v != 0 {
			return v
		}
		return cmp.Compare(a.ID(), b.ID())
	})
	return ops
}

func executeAuthzOperation(
	ctx context.Context,
	exec *AuthorizationExecution,
	op authorization.Operation,
) (reason authorization.Reason, fatalStop authorization.Reason, err error) {
	ic, err := exec.Identity(op.IdentityID())
	if err != nil {
		return "", "", err
	}
	resp, sendErr := ic.Send(ctx, AuthorizationRequest{
		Method: op.Request().Method(),
		URL:    op.Request().URL(),
	})
	if sendErr != nil {
		switch {
		case errors.Is(sendErr, ErrBudgetExhausted):
			return "", authorization.ReasonRequestBudgetExhausted, nil
		case errors.Is(sendErr, ErrBatchDeadline):
			return "", authorization.ReasonExecutionDeadlineExceeded, nil
		case errors.Is(sendErr, ErrRequestTimeout), errors.Is(sendErr, context.DeadlineExceeded):
			return authorization.ReasonTransportTimeout, "", nil
		case errors.Is(sendErr, context.Canceled):
			return "", "", context.Canceled
		case errors.Is(sendErr, httpio.ErrBodyRead):
			return authorization.ReasonResponseTruncated, "", nil
		default:
			return authorization.ReasonTransportFailed, "", nil
		}
	}

	// 429 is returned without body by httpio with Truncated=true; classify as
	// rate_limited before checking body truncation.
	if resp.Status == 429 {
		return authorization.ReasonRateLimited, "", nil
	}
	if resp.Truncated {
		return authorization.ReasonResponseTooLarge, "", nil
	}

	// Evaluate assertions and discard body bytes immediately.
	evaluated := authorization.EvaluateResponse(op, resp.Status, resp.ContentTypes, resp.Body)
	resp.Body = nil
	return evaluated, "", nil
}

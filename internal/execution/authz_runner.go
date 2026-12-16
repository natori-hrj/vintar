package execution

import (
	"cmp"
	"context"
	"errors"
	"math"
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

	res, _, err := runWithAuthorizationExecution(ctx, c, exec)
	return res, err
}

// RunAuthorizationBatch validates and executes a sequence of reviewed
// Authorization Case v1 documents under one shared Governor (sharing request
// budget, inter-request pacing, and batch deadline across case boundaries)
// while verifying that credential expiry covers the conservative duration of
// the entire batch plus the authentication safety margin before sending any
// request.
func RunAuthorizationBatch(
	ctx context.Context,
	cases []authorization.Case,
	p *AuthorizationPolicy,
	now time.Time,
	lookup func(string) (string, bool),
	opts ...AuthorizationClientOptions,
) ([]authorization.RunResult, error) {
	if ctx == nil {
		return nil, errors.New("authorization run context is required")
	}
	if len(cases) == 0 || p == nil {
		return nil, authzErr(
			AuthzCodeAuthConfigInvalid,
			"at least one authorization case and a trusted authorization policy are required.",
			"supply reviewed authorization cases and a valid authorization policy.",
		)
	}
	var opt AuthorizationClientOptions
	if len(opts) > 1 {
		return nil, authzErr(
			AuthzCodeAuthConfigInvalid,
			"multiple authorization client option structs were supplied.",
			"supply at most one AuthorizationClientOptions value.",
		)
	}
	if len(opts) == 1 {
		opt = opts[0]
	}
	if opt.Deadline < 0 {
		return nil, authzErr(
			AuthzCodeAuthConfigInvalid,
			"authorization execution deadline cannot be negative.",
			"supply a positive deadline within the policy envelope or leave it unset.",
		)
	}

	plans := make([]*AuthorizationPreflightPlan, len(cases))
	totalOps := 0
	for n, c := range cases {
		plan, err := PreflightAuthorizationCase(c, p, now)
		if err != nil {
			return nil, err
		}
		plans[n] = plan
		totalOps += len(c.Operations())
	}

	limits := p.Limits()
	if totalOps > limits.MaxRequests {
		return nil, authzErr(
			AuthzCodeRequestBudgetInsufficient,
			"the shared request budget cannot cover the selected authorization batch.",
			"increase the trusted limit or reduce the selected cases before execution.",
		)
	}

	// Conservative full-batch duration: every operation across all cases taking
	// max_timeout_seconds plus inter-request pacing gaps at max_requests_per_second.
	plannedSeconds := float64(totalOps)*limits.MaxTimeoutSeconds + float64(totalOps-1)/limits.MaxRequestsPerSecond
	batchDuration := time.Duration(math.Ceil(plannedSeconds * float64(time.Second)))

	for _, pi := range p.byID {
		if pi.authentication == authorization.AuthRequired && pi.source != nil && pi.source.expiry != nil {
			if now.IsZero() || !pi.source.expiry.After(now.Add(batchDuration+credentialExpiryMargin)) {
				return nil, authzErr(
					AuthzCodeAuthMaterialExpired,
					"credential expiry does not cover the conservative full-batch duration plus the authentication safety margin.",
					"refresh the short-lived credential and update expires_at before retrying.",
				)
			}
		}
	}

	timeout := time.Duration(limits.MaxTimeoutSeconds * float64(time.Second))
	deadline := batchDuration
	if opt.Deadline > 0 && opt.Deadline < deadline {
		deadline = opt.Deadline
	}
	maxDeadline := max(batchDuration, 120*time.Second)
	sharedGovernor, err := newGovernorWithMaxDeadline(PolicyLimits{
		MaxRequests:     limits.MaxRequests,
		Rate:            limits.MaxRequestsPerSecond,
		Timeout:         timeout,
		MaxResponseSize: limits.MaxResponseSize,
		Deadline:        deadline,
	}, maxDeadline)
	if err != nil {
		return nil, authzErr(
			AuthzCodeAuthConfigInvalid,
			"authorization execution limits are outside the supported governor envelope.",
			"supply valid authorization policy limits and deadline.",
		)
	}

	// Validate client default headers against every case's reserved set before
	// resolving any credential.
	if len(opt.DefaultHeaders) > 0 {
		for _, plan := range plans {
			if err := plan.CheckHeaders(opt.DefaultHeaders); err != nil {
				return nil, err
			}
		}
		for name, value := range opt.DefaultHeaders {
			if !httpio.ValidHeader(name, value) {
				return nil, authzErr(
					AuthzCodeAuthConfigInvalid,
					"a client default header has an invalid HTTP header name or value.",
					"supply only syntactically valid HTTP header names and values.",
				)
			}
		}
	}

	// Resolve credentials once across the batch (all cases share the policy's
	// identity roster) before sending the first request, and pass them to each
	// case execution without re-invoking lookup.
	creds, err := plans[0].ResolveCredentials(now, lookup)
	if err != nil {
		return nil, err
	}

	results := make([]authorization.RunResult, 0, len(cases))
	for n, c := range cases {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		exec, err := newAuthorizationExecutionWithPlan(plans[n], sharedGovernor, creds, now, lookup, opt)
		if err != nil {
			return nil, err
		}
		res, fatalStop, runErr := runWithAuthorizationExecution(ctx, c, exec)
		exec.Close()
		if runErr != nil {
			return nil, runErr
		}
		results = append(results, res)
		if fatalStop != "" {
			break
		}
	}
	return results, nil
}

func runWithAuthorizationExecution(
	ctx context.Context,
	c authorization.Case,
	exec *AuthorizationExecution,
) (authorization.RunResult, authorization.Reason, error) {
	ops := OrderedAuthorizationOperations(c)
	results := make([]authorization.OperationResult, 0, len(ops))
	failedControls := make(map[string]bool)
	var stopReason authorization.Reason

	for _, op := range ops {
		if stopReason != "" {
			res, err := authorization.NewOperationResult(op, stopReason)
			if err != nil {
				return authorization.RunResult{}, "", err
			}
			results = append(results, res)
			continue
		}
		if op.Expected() == authorization.ExpectDeny && failedControls[op.IdentityID()] {
			res, err := authorization.NewOperationResult(op, authorization.ReasonPositiveControlFailed)
			if err != nil {
				return authorization.RunResult{}, "", err
			}
			results = append(results, res)
			continue
		}

		reason, fatalStop, err := executeAuthzOperation(ctx, exec, op)
		if err != nil {
			return authorization.RunResult{}, "", err
		}
		if fatalStop != "" {
			stopReason = fatalStop
			res, err := authorization.NewOperationResult(op, stopReason)
			if err != nil {
				return authorization.RunResult{}, "", err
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
			return authorization.RunResult{}, "", err
		}
		results = append(results, res)
	}

	return authorization.NewRunResult(c.ID(), results, exec.RequestsUsed()), stopReason, nil
}

// OrderedAuthorizationOperations returns a copy in dispatch order. Report
// replay must use this order because a deadline stops the remaining suffix.
func OrderedAuthorizationOperations(c authorization.Case) []authorization.Operation {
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

// AuthorizationObservation exposes numeric measurements and aliases only.
// An observer runs synchronously after each attempted operation, including
// operations stopped while waiting for the governor.
type AuthorizationObservation struct {
	CaseID, OperationID                        string
	AppliedLimit, DecodedBytes, EvaluatedBytes int64
	Elapsed                                    time.Duration
	Attempted, Paced                           bool
}

type observerKey struct{}
type observationKey struct{}

// WithAuthorizationObserver attaches a per-run observer without changing the
// public authorization report or exposing any request or response material.
func WithAuthorizationObserver(ctx context.Context, observe func(AuthorizationObservation)) context.Context {
	return context.WithValue(ctx, observerKey{}, observe)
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
	var stats *AuthorizationObservation
	if observe, _ := ctx.Value(observerKey{}).(func(AuthorizationObservation)); observe != nil {
		stats = &AuthorizationObservation{CaseID: exec.plan.CaseID(), OperationID: op.ID()}
		ctx = context.WithValue(ctx, observationKey{}, stats)
		defer func() { observe(*stats) }()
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
	if stats != nil {
		stats.EvaluatedBytes = int64(len(resp.Body))
	}
	evaluated := authorization.EvaluateResponse(op, resp.Status, resp.ContentTypes, resp.Body)
	resp.Body = nil
	return evaluated, "", nil
}

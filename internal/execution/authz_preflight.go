package execution

import (
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/httpurl"
)

// AuthorizationPlannedOperation is one preflighted GET operation bound to its
// exact approved loopback origin.
type AuthorizationPlannedOperation struct {
	operationID string
	identityID  string
	method      authorization.Method
	path        string
	expected    authorization.Expectation
	origin      Origin
}

func (o AuthorizationPlannedOperation) OperationID() string { return o.operationID }
func (o AuthorizationPlannedOperation) IdentityID() string  { return o.identityID }
func (o AuthorizationPlannedOperation) Method() authorization.Method {
	return o.method
}
func (o AuthorizationPlannedOperation) Path() string { return o.path }
func (o AuthorizationPlannedOperation) Expected() authorization.Expectation {
	return o.expected
}
func (o AuthorizationPlannedOperation) Origin() Origin { return o.origin }

// Format omits operation targets and origins from formatted diagnostics.
func (AuthorizationPlannedOperation) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization planned operation redacted>")
}

func (AuthorizationPlannedOperation) String() string {
	return "<authorization planned operation redacted>"
}

// AuthorizationIdentityPlan is one preflighted, secret-free identity binding
// produced by PreflightAuthorizationCase.
type AuthorizationIdentityPlan struct {
	identityID     string
	authentication authorization.AuthenticationMode
	origins        []Origin
	operations     []AuthorizationPlannedOperation
	source         *policyIdentity
}

func (p AuthorizationIdentityPlan) IdentityID() string { return p.identityID }
func (p AuthorizationIdentityPlan) Authentication() authorization.AuthenticationMode {
	return p.authentication
}
func (p AuthorizationIdentityPlan) Origins() []Origin { return slices.Clone(p.origins) }
func (p AuthorizationIdentityPlan) Operations() []AuthorizationPlannedOperation {
	return slices.Clone(p.operations)
}

// Format omits identity binding details from formatted diagnostics.
func (AuthorizationIdentityPlan) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization identity plan redacted>")
}

func (AuthorizationIdentityPlan) String() string {
	return "<authorization identity plan redacted>"
}

// AuthorizationPreflightPlan is the complete, immutable, secret-free result of
// binding an Authorization Case v1 to an Authorization Execution Policy v1.
type AuthorizationPreflightPlan struct {
	validated        bool
	caseID           string
	caseSHA256       string
	environmentClass string
	limits           AuthorizationPolicyLimits
	plannedDuration  time.Duration
	reservedHeaders  []string
	reservedSet      map[string]struct{}
	identities       []AuthorizationIdentityPlan
}

func (p *AuthorizationPreflightPlan) CaseID() string           { return p.caseID }
func (p *AuthorizationPreflightPlan) CaseSHA256() string       { return p.caseSHA256 }
func (p *AuthorizationPreflightPlan) EnvironmentClass() string { return p.environmentClass }
func (p *AuthorizationPreflightPlan) Limits() AuthorizationPolicyLimits {
	return p.limits
}
func (p *AuthorizationPreflightPlan) PlannedDuration() time.Duration { return p.plannedDuration }
func (p *AuthorizationPreflightPlan) ReservedHeaders() []string {
	return slices.Clone(p.reservedHeaders)
}
func (p *AuthorizationPreflightPlan) Identities() []AuthorizationIdentityPlan {
	out := make([]AuthorizationIdentityPlan, len(p.identities))
	for i, ident := range p.identities {
		ident.origins = slices.Clone(ident.origins)
		ident.operations = slices.Clone(ident.operations)
		out[i] = ident
	}
	return out
}

func (p *AuthorizationPreflightPlan) clone() *AuthorizationPreflightPlan {
	if p == nil {
		return nil
	}
	reservedSet := make(map[string]struct{}, len(p.reservedSet))
	for k := range p.reservedSet {
		reservedSet[k] = struct{}{}
	}
	return &AuthorizationPreflightPlan{
		validated:        p.validated,
		caseID:           p.caseID,
		caseSHA256:       p.caseSHA256,
		environmentClass: p.environmentClass,
		limits:           p.limits,
		plannedDuration:  p.plannedDuration,
		reservedHeaders:  slices.Clone(p.reservedHeaders),
		reservedSet:      reservedSet,
		identities:       p.Identities(),
	}
}

// Format omits plan targets, origins, and bindings from formatted diagnostics.
func (AuthorizationPreflightPlan) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization preflight plan redacted>")
}

func (AuthorizationPreflightPlan) String() string {
	return "<authorization preflight plan redacted>"
}

// CheckHeaders rejects duplicate header names or collisions with the run-wide
// reserved header set (including Host and all provider-owned headers).
func (p *AuthorizationPreflightPlan) CheckHeaders(headers map[string]string) error {
	if p == nil || !p.validated {
		return authzErr(
			AuthzCodeAuthCollision,
			"headers cannot be validated without a preflighted authorization plan.",
			"run secret-free preflight before validating request headers.",
		)
	}
	seen := make(map[string]struct{}, len(headers))
	for name := range headers {
		folded := strings.ToLower(name)
		if _, dup := seen[folded]; dup {
			return authzCollisionErr()
		}
		if _, reserved := p.reservedSet[folded]; reserved {
			return authzCollisionErr()
		}
		seen[folded] = struct{}{}
	}
	return nil
}

// ResolveCredentials rechecks expiry for every required identity against now
// before consulting lookup, then reads credential environment variables once
// per required identity. Unauthenticated identities do not consult lookup.
// On error, no partial credentials are returned.
func (p *AuthorizationPreflightPlan) ResolveCredentials(now time.Time, lookup func(string) (string, bool)) (map[string]Credential, error) {
	if p == nil || !p.validated {
		return nil, authzErr(
			AuthzCodeApprovalMismatch,
			"credentials cannot be resolved without a preflighted authorization plan.",
			"run secret-free preflight before resolving credentials.",
		)
	}
	for _, ident := range p.identities {
		if ident.authentication != authorization.AuthRequired {
			continue
		}
		if ident.source == nil {
			return nil, authzErr(
				AuthzCodeAuthConfigInvalid,
				"an authenticated identity is missing its credential configuration.",
				"configure credential_kind, env_var, and header_name in the authorization policy.",
			)
		}
		if ident.source.expiry != nil && (now.IsZero() || !ident.source.expiry.After(now.Add(p.plannedDuration+credentialExpiryMargin))) {
			return nil, authzErr(
				AuthzCodeAuthMaterialExpired,
				"credential expiry does not cover the conservative full-run duration plus the authentication safety margin.",
				"refresh the short-lived credential and update expires_at before retrying.",
			)
		}
	}
	resolved := make(map[string]Credential)
	for _, ident := range p.identities {
		if ident.authentication != authorization.AuthRequired {
			continue
		}
		cred, err := ident.source.credential(lookup)
		if err != nil {
			return nil, wrapAuthzCredentialError(err)
		}
		resolved[ident.identityID] = cred
	}
	return resolved, nil
}

// PrepareAuthorizationCredentials runs complete secret-free preflight first and
// resolves credentials only if preflight succeeds. When preflight fails, lookup
// is never called.
func PrepareAuthorizationCredentials(
	c authorization.Case,
	p *AuthorizationPolicy,
	now time.Time,
	lookup func(string) (string, bool),
) (*AuthorizationPreflightPlan, map[string]Credential, error) {
	plan, err := PreflightAuthorizationCase(c, p, now)
	if err != nil {
		return nil, nil, err
	}
	creds, err := plan.ResolveCredentials(now, lookup)
	if err != nil {
		return nil, nil, err
	}
	return plan, creds, nil
}

// PreflightAuthorizationCase performs complete secret-free validation binding
// one Authorization Case v1 to an Authorization Execution Policy v1. It never
// reads credential environment variables or performs network I/O.
func PreflightAuthorizationCase(
	c authorization.Case,
	p *AuthorizationPolicy,
	now time.Time,
) (*AuthorizationPreflightPlan, error) {
	caseOps := c.Operations()
	caseIdentities := c.Identities()
	if p == nil || c.ID() == "" || len(caseOps) == 0 || len(caseIdentities) == 0 {
		return nil, authzApprovalMismatchErr()
	}

	var matchedApprovals []AuthorizationCaseApproval
	for _, approval := range p.approvals {
		if approval.caseID == c.ID() {
			matchedApprovals = append(matchedApprovals, approval)
		}
	}
	if len(matchedApprovals) == 0 {
		return nil, authzApprovalMismatchErr()
	}
	for _, approval := range matchedApprovals {
		if approval.caseSHA256 != c.SHA256() || approval.environmentClass != c.EnvironmentClass() {
			return nil, authzApprovalMismatchErr()
		}
	}

	if len(caseIdentities) != len(p.byID) {
		return nil, authzIdentityMismatchErr()
	}
	for _, ci := range caseIdentities {
		pi, ok := p.byID[ci.ID()]
		if !ok || pi.authentication != ci.Authentication() {
			return nil, authzIdentityMismatchErr()
		}
	}

	type opTuple struct {
		operationID string
		identityID  string
		method      authorization.Method
		path        string
		expected    authorization.Expectation
		origin      Origin
	}

	approvedSet := make(map[opTuple]struct{}, len(caseOps))
	approvedCount := 0
	for _, approval := range matchedApprovals {
		for _, op := range approval.operations {
			tuple := opTuple{
				operationID: op.operationID,
				identityID:  op.identityID,
				method:      op.method,
				path:        op.path,
				expected:    op.expected,
				origin:      approval.origin,
			}
			if _, dup := approvedSet[tuple]; dup {
				return nil, authzOperationMismatchErr()
			}
			approvedSet[tuple] = struct{}{}
			approvedCount++
		}
	}

	plannedSet := make(map[opTuple]struct{}, len(caseOps))
	originsByIdentity := make(map[string][]Origin, len(caseIdentities))
	originSeenByIdentity := make(map[string]map[Origin]struct{}, len(caseIdentities))
	opsByIdentity := make(map[string][]AuthorizationPlannedOperation, len(caseIdentities))
	for _, op := range caseOps {
		req := op.Request()
		allowedOrigin, err := ParseLoopbackOrigin(req.AllowedOrigin())
		if err != nil {
			return nil, authzPolicyOriginErr()
		}
		_, literalOrigin, err := httpurl.Parse(req.URL())
		if err != nil {
			return nil, authzPolicyOriginErr()
		}
		urlOrigin := Origin{scheme: literalOrigin.Scheme, host: literalOrigin.Host, port: literalOrigin.Port}
		reqOrigin := req.Origin()
		normalizedOrigin := Origin{scheme: reqOrigin.Scheme, host: reqOrigin.Host, port: reqOrigin.Port}
		if (urlOrigin.host != "127.0.0.1" && urlOrigin.host != "::1") ||
			urlOrigin != allowedOrigin || normalizedOrigin != allowedOrigin {
			return nil, authzPolicyOriginErr()
		}
		origin := allowedOrigin
		tuple := opTuple{
			operationID: op.ID(),
			identityID:  op.IdentityID(),
			method:      req.Method(),
			path:        req.Path(),
			expected:    op.Expected(),
			origin:      origin,
		}
		plannedSet[tuple] = struct{}{}
		if _, ok := originSeenByIdentity[op.IdentityID()]; !ok {
			originSeenByIdentity[op.IdentityID()] = make(map[Origin]struct{})
		}
		if _, exists := originSeenByIdentity[op.IdentityID()][origin]; !exists {
			originSeenByIdentity[op.IdentityID()][origin] = struct{}{}
			originsByIdentity[op.IdentityID()] = append(originsByIdentity[op.IdentityID()], origin)
		}
		opsByIdentity[op.IdentityID()] = append(opsByIdentity[op.IdentityID()], AuthorizationPlannedOperation{
			operationID: op.ID(),
			identityID:  op.IdentityID(),
			method:      op.Request().Method(),
			path:        op.Request().Path(),
			expected:    op.Expected(),
			origin:      origin,
		})
	}

	if approvedCount != len(plannedSet) || len(approvedSet) != len(plannedSet) {
		return nil, authzOperationMismatchErr()
	}
	for tuple := range plannedSet {
		if _, ok := approvedSet[tuple]; !ok {
			return nil, authzOperationMismatchErr()
		}
	}

	if len(caseOps) > p.limits.MaxRequests {
		return nil, authzErr(
			AuthzCodeRequestBudgetInsufficient,
			"the shared request budget cannot cover the complete case.",
			"increase the trusted limit or reduce the reviewed case before execution.",
		)
	}

	// Conservative full-run duration: every operation taking max_timeout_seconds
	// plus inter-request pacing gaps at max_requests_per_second.
	opCount := len(caseOps)
	plannedSeconds := float64(opCount)*p.limits.MaxTimeoutSeconds + float64(opCount-1)/p.limits.MaxRequestsPerSecond
	plannedDuration := time.Duration(math.Ceil(plannedSeconds * float64(time.Second)))

	reservedSet := map[string]struct{}{
		"authorization":       {},
		"cookie":              {},
		"host":                {},
		"proxy-authorization": {},
	}
	identityPlans := make([]AuthorizationIdentityPlan, 0, len(caseIdentities))
	for _, ci := range caseIdentities {
		pi := p.byID[ci.ID()]
		if pi.authentication == authorization.AuthRequired {
			if pi.source == nil {
				return nil, authzErr(
					AuthzCodeAuthConfigInvalid,
					"an authenticated identity is missing its credential configuration.",
					"configure credential_kind, env_var, and header_name in the authorization policy.",
				)
			}
			if pi.source.expiry != nil && (now.IsZero() || !pi.source.expiry.After(now.Add(plannedDuration+credentialExpiryMargin))) {
				return nil, authzErr(
					AuthzCodeAuthMaterialExpired,
					"credential expiry does not cover the conservative full-run duration plus the authentication safety margin.",
					"refresh the short-lived credential and update expires_at before retrying.",
				)
			}
			reservedSet["authorization"] = struct{}{}
			reservedSet[strings.ToLower(pi.source.header)] = struct{}{}
		}
		identityPlans = append(identityPlans, AuthorizationIdentityPlan{
			identityID:     ci.ID(),
			authentication: ci.Authentication(),
			origins:        originsByIdentity[ci.ID()],
			operations:     opsByIdentity[ci.ID()],
			source:         pi.source,
		})
	}

	reservedHeaders := make([]string, 0, len(reservedSet))
	for name := range reservedSet {
		reservedHeaders = append(reservedHeaders, name)
	}
	slices.Sort(reservedHeaders)

	return &AuthorizationPreflightPlan{
		validated:        true,
		caseID:           c.ID(),
		caseSHA256:       c.SHA256(),
		environmentClass: c.EnvironmentClass(),
		limits:           p.limits,
		plannedDuration:  plannedDuration,
		reservedHeaders:  reservedHeaders,
		reservedSet:      reservedSet,
		identities:       identityPlans,
	}, nil
}

func wrapAuthzCredentialError(err error) error {
	switch {
	case errors.Is(err, errAuthMissing):
		return authzErr(
			AuthzCodeAuthMaterialUnavailable,
			"a required credential environment variable is unset or empty.",
			"supply the approved short-lived credential before execution.",
		)
	case errors.Is(err, errAuthConflict):
		return authzCollisionErr()
	default:
		return authzErr(
			AuthzCodeAuthConfigInvalid,
			"a resolved credential value is invalid for its declared credential kind.",
			"verify the credential format in the protected runtime environment.",
		)
	}
}

func authzApprovalMismatchErr() error {
	return authzErr(
		AuthzCodeApprovalMismatch,
		"the case is not bound to matching trusted approvals.",
		"approve the exact case digest and environment class before execution.",
	)
}

func authzIdentityMismatchErr() error {
	return authzErr(
		AuthzCodeIdentityMismatch,
		"case and policy identities do not match exactly.",
		"approve every case identity with the same authentication mode.",
	)
}

func authzOperationMismatchErr() error {
	return authzErr(
		AuthzCodeOperationMismatch,
		"case operations do not match the trusted approvals exactly.",
		"approve every exact identity, method, path, origin, and expectation.",
	)
}

func authzCollisionErr() error {
	return authzErr(
		AuthzCodeAuthCollision,
		"a request contains duplicate headers or collides with a provider-owned header.",
		"remove provider-owned headers from request defaults and configure them only through authorization policy.",
	)
}

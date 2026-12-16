package execution

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution/internal/httpio"
	"github.com/natori-hrj/vintar/internal/httpurl"
)

// AuthorizationClientOptions configures optional defaults and a tightened run
// deadline for NewAuthorizationExecution. A supplied deadline can only tighten
// the policy-derived planned duration, never extend it.
type AuthorizationClientOptions struct {
	DefaultHeaders map[string]string
	Deadline       time.Duration
}

// AuthorizationRequest describes one GET dispatch against a preflight-approved
// operation.
type AuthorizationRequest struct {
	Method  authorization.Method
	URL     string
	Headers map[string]string
}

// AuthorizationResponse is the bounded, redacted response returned by an
// isolated authorization identity context.
type AuthorizationResponse struct {
	Status       int
	ContentType  string
	ContentTypes []string
	Body         []byte
	Truncated    bool
	Elapsed      time.Duration
}

// Format omits response body bytes and metadata from formatted diagnostics.
func (AuthorizationResponse) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization response redacted>")
}

func (AuthorizationResponse) String() string {
	return "<authorization response redacted>"
}

type approvedDispatchKey struct {
	method authorization.Method
	origin Origin
	path   string
}

// AuthorizationIdentityContext owns one isolated HTTP client, connection pool,
// cookie jar, approved operation set, and optional credential for a single
// identity while sharing the run-wide governor.
type AuthorizationIdentityContext struct {
	exec           *AuthorizationExecution
	identityID     string
	authentication authorization.AuthenticationMode
	client         *httpio.IdentityClient
	approved       map[approvedDispatchKey]AuthorizationPlannedOperation
	credential     Credential
	hasCredential  bool
}

func (c *AuthorizationIdentityContext) IdentityID() string {
	if c == nil {
		return ""
	}
	return c.identityID
}

func (c *AuthorizationIdentityContext) Authentication() authorization.AuthenticationMode {
	if c == nil {
		return ""
	}
	return c.authentication
}

// Format omits targets, origins, and credentials from formatted diagnostics.
func (AuthorizationIdentityContext) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization identity context redacted>")
}

func (AuthorizationIdentityContext) String() string {
	return "<authorization identity context redacted>"
}

// AuthorizationExecution holds one isolated execution context per declared
// identity and one shared Governor enforcing run-wide budget, rate, and deadline.
type AuthorizationExecution struct {
	mu               *sync.Mutex
	closed           *bool
	runCtx           context.Context
	runCancel        context.CancelFunc
	requestsUsed     *atomic.Int64
	plan             *AuthorizationPreflightPlan
	governor         *Governor
	timeout          time.Duration
	defaultHeaders   map[string]string
	suppressDefaults map[string]struct{}
	identities       map[string]*AuthorizationIdentityContext
	order            []*AuthorizationIdentityContext
}

// Format omits targets, origins, headers, and credentials from diagnostics.
func (AuthorizationExecution) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization execution redacted>")
}

func (AuthorizationExecution) String() string {
	return "<authorization execution redacted>"
}

// NewAuthorizationExecution runs complete secret-free preflight, validates
// client default headers against the run-wide reserved set, resolves
// credentials once per required identity, and composes one isolated HTTP client,
// connection pool, and cookie jar per identity (including unauthenticated
// identities) behind a single shared Governor.
func NewAuthorizationExecution(
	c authorization.Case,
	p *AuthorizationPolicy,
	now time.Time,
	lookup func(string) (string, bool),
	opts ...AuthorizationClientOptions,
) (*AuthorizationExecution, error) {
	plan, err := PreflightAuthorizationCase(c, p, now)
	if err != nil {
		return nil, err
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

	return newAuthorizationExecutionWithPlan(plan, nil, nil, now, lookup, opt)
}

func newAuthorizationExecutionWithPlan(
	plan *AuthorizationPreflightPlan,
	sharedGovernor *Governor,
	preResolved map[string]Credential,
	now time.Time,
	lookup func(string) (string, bool),
	opt AuthorizationClientOptions,
) (*AuthorizationExecution, error) {
	defaultHeaders := make(map[string]string, len(opt.DefaultHeaders))
	if len(opt.DefaultHeaders) > 0 {
		if err := plan.CheckHeaders(opt.DefaultHeaders); err != nil {
			return nil, err
		}
		for name, value := range opt.DefaultHeaders {
			if !httpio.ValidHeader(name, value) {
				return nil, authzErr(
					AuthzCodeAuthConfigInvalid,
					"a client default header has an invalid HTTP header name or value.",
					"supply only syntactically valid HTTP header names and values.",
				)
			}
			defaultHeaders[name] = value
		}
	}

	if opt.Deadline < 0 {
		return nil, authzErr(
			AuthzCodeAuthConfigInvalid,
			"authorization execution deadline cannot be negative.",
			"supply a positive deadline within the policy envelope or leave it unset.",
		)
	}

	limits := plan.Limits()
	timeout := time.Duration(limits.MaxTimeoutSeconds * float64(time.Second))
	governor := sharedGovernor
	if governor == nil {
		deadline := plan.PlannedDuration()
		if opt.Deadline > 0 && opt.Deadline < deadline {
			deadline = opt.Deadline
		}
		maxDeadline := max(plan.PlannedDuration(), 120*time.Second)
		var err error
		governor, err = newGovernorWithMaxDeadline(PolicyLimits{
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
	}

	// Resolve credentials only after preflight, default headers, and governor
	// configuration are all validated. Reuse pre-resolved credentials when
	// executing a preflighted batch so each identity is resolved once.
	creds := preResolved
	if creds == nil {
		var err error
		creds, err = plan.ResolveCredentials(now, lookup)
		if err != nil {
			return nil, err
		}
	}

	reservedList := plan.ReservedHeaders()
	suppressDefaults := make(map[string]struct{}, len(reservedList))
	for _, name := range reservedList {
		suppressDefaults[name] = struct{}{}
	}

	closedFlag := false
	runCtx, runCancel := context.WithCancel(context.Background())
	exec := &AuthorizationExecution{
		mu:               new(sync.Mutex),
		closed:           &closedFlag,
		runCtx:           runCtx,
		runCancel:        runCancel,
		requestsUsed:     new(atomic.Int64),
		plan:             plan,
		governor:         governor,
		timeout:          timeout,
		defaultHeaders:   defaultHeaders,
		suppressDefaults: suppressDefaults,
		identities:       make(map[string]*AuthorizationIdentityContext, len(plan.Identities())),
		order:            make([]*AuthorizationIdentityContext, 0, len(plan.Identities())),
	}

	for _, identPlan := range plan.Identities() {
		approved := make(map[approvedDispatchKey]AuthorizationPlannedOperation, len(identPlan.Operations()))
		for _, op := range identPlan.Operations() {
			key := approvedDispatchKey{
				method: op.Method(),
				origin: op.Origin(),
				path:   op.Path(),
			}
			approved[key] = op
		}
		ic := &AuthorizationIdentityContext{
			exec:           exec,
			identityID:     identPlan.IdentityID(),
			authentication: identPlan.Authentication(),
			client:         httpio.NewIdentityClient(),
			approved:       approved,
		}
		if identPlan.Authentication() == authorization.AuthRequired {
			cred, ok := creds[identPlan.IdentityID()]
			if !ok {
				exec.Close()
				return nil, authzErr(
					AuthzCodeAuthMaterialUnavailable,
					"a required identity is missing its resolved credential.",
					"verify credential configuration for every authenticated identity.",
				)
			}
			ic.credential = cred
			ic.hasCredential = true
		}
		exec.identities[identPlan.IdentityID()] = ic
		exec.order = append(exec.order, ic)
	}

	return exec, nil
}

// Plan returns a defensive copy of the preflighted secret-free plan bound to
// this execution. Mutating the returned value does not affect the execution.
func (e *AuthorizationExecution) Plan() *AuthorizationPreflightPlan {
	if e == nil || e.plan == nil {
		return nil
	}
	return e.plan.clone()
}

// RequestsUsed returns the number of HTTP requests dispatched in this execution.
func (e *AuthorizationExecution) RequestsUsed() int {
	if e == nil || e.requestsUsed == nil {
		return 0
	}
	return int(e.requestsUsed.Load())
}

// Identity returns the isolated execution context for one declared identity.
func (e *AuthorizationExecution) Identity(identityID string) (*AuthorizationIdentityContext, error) {
	if e == nil || e.mu == nil || e.closed == nil {
		return nil, authzIdentityUnavailableErr()
	}
	e.mu.Lock()
	closed := *e.closed
	ic, ok := e.identities[identityID]
	e.mu.Unlock()
	if closed {
		return nil, authzExecutionClosedErr()
	}
	if !ok {
		return nil, authzIdentityUnavailableErr()
	}
	copyCtx := *ic
	return &copyCtx, nil
}

// Close cancels any waiting or in-flight dispatches, releases all per-identity
// idle connections, and prevents future sends.
func (e *AuthorizationExecution) Close() {
	if e == nil || e.mu == nil || e.closed == nil {
		return
	}
	e.mu.Lock()
	if *e.closed {
		e.mu.Unlock()
		return
	}
	*e.closed = true
	cancel := e.runCancel
	clients := make([]*httpio.IdentityClient, len(e.order))
	for i, ic := range e.order {
		clients[i] = ic.client
	}
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for i := len(clients) - 1; i >= 0; i-- {
		clients[i].Close()
	}
}

// Send dispatches one approved literal GET request through this identity's
// isolated HTTP client, connection pool, and cookie jar while enforcing the
// run-wide reserved headers, exact-origin operation approval, and shared
// governor (budget, rate limit, deadline, and bounded response read).
func (c *AuthorizationIdentityContext) Send(ctx context.Context, req AuthorizationRequest) (AuthorizationResponse, error) {
	if c == nil || c.exec == nil || c.exec.mu == nil || c.exec.closed == nil || c.client == nil {
		return AuthorizationResponse{}, authzExecutionClosedErr()
	}
	if ctx == nil {
		return AuthorizationResponse{}, errors.New("authorization request context is required")
	}

	c.exec.mu.Lock()
	closed := *c.exec.closed
	c.exec.mu.Unlock()
	if closed {
		return AuthorizationResponse{}, authzExecutionClosedErr()
	}

	if req.Method != authorization.MethodGET {
		return AuthorizationResponse{}, authzOperationUnapprovedErr()
	}
	parsed, literalOrigin, err := httpurl.Parse(req.URL)
	if err != nil || parsed.ForceQuery || parsed.RawQuery != "" {
		return AuthorizationResponse{}, authzOperationUnapprovedErr()
	}
	origin := Origin{scheme: literalOrigin.Scheme, host: literalOrigin.Host, port: literalOrigin.Port}
	if origin.host != "127.0.0.1" && origin.host != "::1" {
		return AuthorizationResponse{}, authzOperationUnapprovedErr()
	}
	key := approvedDispatchKey{
		method: req.Method,
		origin: origin,
		path:   parsed.EscapedPath(),
	}
	if _, ok := c.approved[key]; !ok {
		return AuthorizationResponse{}, authzOperationUnapprovedErr()
	}

	// Validate request headers and merge with pre-validated client defaults
	// against the run-wide reserved header set before applying any credential.
	if err := c.exec.plan.CheckHeaders(req.Headers); err != nil {
		return AuthorizationResponse{}, err
	}
	finalHeaders, err := mergeNonCollidingHeaders(c.exec.defaultHeaders, req.Headers)
	if err != nil {
		return AuthorizationResponse{}, err
	}
	if err := c.exec.plan.CheckHeaders(finalHeaders); err != nil {
		return AuthorizationResponse{}, err
	}

	for name, value := range req.Headers {
		if !httpio.ValidHeader(name, value) {
			return AuthorizationResponse{}, authzErr(
				AuthzCodeAuthConfigInvalid,
				"a request header has an invalid HTTP header name or value.",
				"supply only syntactically valid HTTP header names and values.",
			)
		}
	}

	// Apply this identity's credential only after exact-origin operation
	// approval and reserved-header checks succeed.
	if c.hasCredential {
		if err := c.credential.Apply(finalHeaders); err != nil {
			return AuthorizationResponse{}, wrapAuthzCredentialError(err)
		}
	}

	sendCtx, cancelSend := context.WithCancel(ctx)
	defer cancelSend()
	stopCancel := context.AfterFunc(c.exec.runCtx, cancelSend)
	defer stopCancel()

	var response AuthorizationResponse
	var sendErr error
	err = c.exec.governor.run(sendCtx, func(reqCtx context.Context, limit int64) (bool, error) {
		c.exec.mu.Lock()
		isClosed := *c.exec.closed
		c.exec.mu.Unlock()
		if isClosed || c.exec.runCtx.Err() != nil {
			return false, authzExecutionClosedErr()
		}
		c.exec.requestsUsed.Add(1)
		var res httpio.IdentityResponse
		res, sendErr = c.client.Send(reqCtx, httpio.Request{
			Method:  string(req.Method),
			URL:     req.URL,
			Headers: finalHeaders,
		}, c.exec.timeout, limit, c.exec.suppressDefaults)
		if stats, _ := ctx.Value(observationKey{}).(*AuthorizationObservation); stats != nil {
			stats.Attempted = true
			stats.AppliedLimit = res.AppliedLimit
			stats.DecodedBytes = res.DecodedBytesRead
			stats.Elapsed = res.Elapsed
		}
		if sendErr != nil {
			return false, nil
		}
		response = AuthorizationResponse{
			Status:       res.Status,
			ContentType:  res.ContentType,
			ContentTypes: res.ContentTypes,
			Body:         res.Body,
			Truncated:    res.Truncated,
			Elapsed:      res.Elapsed,
		}
		return false, nil
	}, false)
	if err != nil {
		if c.exec.runCtx.Err() != nil {
			return AuthorizationResponse{}, authzExecutionClosedErr()
		}
		return AuthorizationResponse{}, err
	}
	if sendErr != nil {
		return AuthorizationResponse{}, sendErr
	}
	return response, nil
}

func mergeNonCollidingHeaders(defaults, overrides map[string]string) (map[string]string, error) {
	merged := make(map[string]string, len(defaults)+len(overrides))
	seen := make(map[string]struct{}, len(defaults)+len(overrides))
	for name, value := range defaults {
		folded := strings.ToLower(name)
		if _, dup := seen[folded]; dup {
			return nil, authzCollisionErr()
		}
		seen[folded] = struct{}{}
		merged[name] = value
	}
	for name, value := range overrides {
		folded := strings.ToLower(name)
		if _, dup := seen[folded]; dup {
			return nil, authzCollisionErr()
		}
		seen[folded] = struct{}{}
		merged[name] = value
	}
	return merged, nil
}

func authzIdentityUnavailableErr() error {
	return authzErr(
		AuthzCodeIdentityUnavailable,
		"the selected identity has no execution context in this run.",
		"select one identity declared by the preflighted authorization case.",
	)
}

func authzOperationUnapprovedErr() error {
	return authzErr(
		AuthzCodeOperationUnapproved,
		"the request is not an exact GET operation approved for this identity and origin.",
		"dispatch only the approved method, loopback origin, and byte-preserved path through its bound identity.",
	)
}

func authzExecutionClosedErr() error {
	return authzErr(
		AuthzCodeExecutionClosed,
		"the authorization execution context is closed.",
		"create a new authorization execution context before dispatching requests.",
	)
}

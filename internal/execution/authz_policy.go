package execution

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution/internal/policyfile"
	"github.com/natori-hrj/vintar/internal/httpurl"
	"github.com/natori-hrj/vintar/internal/strictjson"
)

const (
	// EnvAuthorizationPolicyJSON selects an inline JSON Authorization Execution Policy v1.
	EnvAuthorizationPolicyJSON = "VINTAR_AUTHORIZATION_POLICY_JSON"
	// EnvAuthorizationPolicyFile selects a file path for Authorization Execution Policy v1.
	EnvAuthorizationPolicyFile = "VINTAR_AUTHORIZATION_POLICY_FILE"

	authzPolicyType        = "authorization_execution"
	maxAuthzPolicyEntities = 32
	maxAuthzApprovals      = 128
	maxAuthzOperations     = 128
	maxAuthzRequests       = 256
	maxAuthzResponseSize   = 1_048_576
)

// AuthzCode is a closed diagnostic code for Authorization Execution Policy v1
// loading, validation, and preflight.
type AuthzCode string

const (
	AuthzCodePolicyRequired                  AuthzCode = "authorization_runtime_policy_required"
	AuthzCodePolicySourceInvalid             AuthzCode = "authorization_policy_source_invalid"
	AuthzCodePolicyUnreadable                AuthzCode = "authorization_policy_unreadable"
	AuthzCodePolicySchemaInvalid             AuthzCode = "authorization_policy_schema_invalid"
	AuthzCodePolicyOriginInvalid             AuthzCode = "authorization_policy_origin_invalid"
	AuthzCodePolicyPathTemplateUnsupported   AuthzCode = "authorization_policy_path_template_unsupported"
	AuthzCodePolicyPathDotSegmentUnsupported AuthzCode = "authorization_policy_path_dot_segment_unsupported"
	AuthzCodePolicyRequestTargetChanged      AuthzCode = "authorization_policy_request_target_changed"
	AuthzCodePolicyExpiryInvalid             AuthzCode = "authorization_policy_expiry_invalid"
	AuthzCodeApprovalMismatch                AuthzCode = "authorization_approval_mismatch"
	AuthzCodeIdentityMismatch                AuthzCode = "authorization_identity_mismatch"
	AuthzCodeOperationMismatch               AuthzCode = "authorization_operation_mismatch"
	AuthzCodeRequestBudgetInsufficient       AuthzCode = "authorization_request_budget_insufficient"
	AuthzCodeAuthMaterialExpired             AuthzCode = "auth_material_expired"
	AuthzCodeAuthMaterialUnavailable         AuthzCode = "auth_material_unavailable"
	AuthzCodeAuthConfigInvalid               AuthzCode = "auth_configuration_invalid"
	AuthzCodeAuthCollision                   AuthzCode = "auth_collision"
	AuthzCodeIdentityUnavailable             AuthzCode = "authorization_identity_unavailable"
	AuthzCodeOperationUnapproved             AuthzCode = "authorization_operation_unapproved"
	AuthzCodeExecutionClosed                 AuthzCode = "authorization_execution_closed"
)

// AuthorizationError is a closed diagnostic that never echoes policy values,
// origins, paths, environment variable names, or credential material.
type AuthorizationError struct {
	Code    AuthzCode
	why     string
	instead string
}

func (e *AuthorizationError) Error() string {
	return string(e.Code) + ": Why: " + e.why + " Instead: " + e.instead
}

// AuthzCodeOf extracts the closed AuthzCode from an error, if present.
func AuthzCodeOf(err error) (AuthzCode, bool) {
	var ae *AuthorizationError
	if errors.As(err, &ae) {
		return ae.Code, true
	}
	return "", false
}

func authzErr(code AuthzCode, why, instead string) error {
	return &AuthorizationError{Code: code, why: why, instead: instead}
}

var authzPolicyAlias = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// AuthorizationPolicyLimits are the aggregate ceilings declared by an
// Authorization Execution Policy v1 document.
type AuthorizationPolicyLimits struct {
	MaxRequests          int
	MaxRequestsPerSecond float64
	MaxTimeoutSeconds    float64
	MaxResponseSize      int64
}

// AuthorizationPolicyIdentity is an immutable, secret-free identity binding in
// Authorization Execution Policy v1.
type AuthorizationPolicyIdentity struct {
	identityID     string
	authentication authorization.AuthenticationMode
	source         *policyIdentity
}

func (i AuthorizationPolicyIdentity) IdentityID() string { return i.identityID }
func (i AuthorizationPolicyIdentity) Authentication() authorization.AuthenticationMode {
	return i.authentication
}

// Format omits identity and environment metadata from formatted diagnostics.
func (AuthorizationPolicyIdentity) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization policy identity redacted>")
}

func (AuthorizationPolicyIdentity) String() string {
	return "<authorization policy identity redacted>"
}

// AuthorizationOperationApproval is one approved literal GET operation inside a
// case approval.
type AuthorizationOperationApproval struct {
	operationID string
	identityID  string
	method      authorization.Method
	path        string
	expected    authorization.Expectation
}

func (o AuthorizationOperationApproval) OperationID() string { return o.operationID }
func (o AuthorizationOperationApproval) IdentityID() string  { return o.identityID }
func (o AuthorizationOperationApproval) Method() authorization.Method {
	return o.method
}
func (o AuthorizationOperationApproval) Path() string { return o.path }
func (o AuthorizationOperationApproval) Expected() authorization.Expectation {
	return o.expected
}

// Format omits operation paths from formatted diagnostics.
func (AuthorizationOperationApproval) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization operation approval redacted>")
}

func (AuthorizationOperationApproval) String() string {
	return "<authorization operation approval redacted>"
}

// AuthorizationCaseApproval binds one case digest, exact loopback origin,
// environment class, and reviewed GET operation set.
type AuthorizationCaseApproval struct {
	caseID           string
	caseSHA256       string
	origin           Origin
	environmentClass string
	operations       []AuthorizationOperationApproval
}

func (a AuthorizationCaseApproval) CaseID() string           { return a.caseID }
func (a AuthorizationCaseApproval) CaseSHA256() string       { return a.caseSHA256 }
func (a AuthorizationCaseApproval) Origin() Origin           { return a.origin }
func (a AuthorizationCaseApproval) EnvironmentClass() string { return a.environmentClass }
func (a AuthorizationCaseApproval) Operations() []AuthorizationOperationApproval {
	return slices.Clone(a.operations)
}

// Format omits origins and paths from formatted diagnostics.
func (AuthorizationCaseApproval) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization case approval redacted>")
}

func (AuthorizationCaseApproval) String() string {
	return "<authorization case approval redacted>"
}

// AuthorizationPolicy is an immutable, secret-free Authorization Execution
// Policy v1. Its zero value grants nothing.
type AuthorizationPolicy struct {
	limits     AuthorizationPolicyLimits
	identities []AuthorizationPolicyIdentity
	byID       map[string]AuthorizationPolicyIdentity
	approvals  []AuthorizationCaseApproval
}

// Limits returns a copy of the aggregate ceilings, or zero limits for nil.
func (p *AuthorizationPolicy) Limits() AuthorizationPolicyLimits {
	if p == nil {
		return AuthorizationPolicyLimits{}
	}
	return p.limits
}

// Identities returns a cloned slice of declared policy identities.
func (p *AuthorizationPolicy) Identities() []AuthorizationPolicyIdentity {
	if p == nil {
		return nil
	}
	return slices.Clone(p.identities)
}

// Approvals returns a cloned slice of declared case approvals.
func (p *AuthorizationPolicy) Approvals() []AuthorizationCaseApproval {
	if p == nil {
		return nil
	}
	out := make([]AuthorizationCaseApproval, len(p.approvals))
	for i, a := range p.approvals {
		a.operations = slices.Clone(a.operations)
		out[i] = a
	}
	return out
}

// Format omits policy content from diagnostics.
func (AuthorizationPolicy) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization policy redacted>")
}

func (AuthorizationPolicy) String() string {
	return "<authorization policy redacted>"
}

// LoadAuthorizationPolicy reads the trusted Authorization Execution Policy v1
// from VINTAR_AUTHORIZATION_POLICY_JSON (preferred) or
// VINTAR_AUTHORIZATION_POLICY_FILE. Presence of the inline variable, even empty
// or invalid, prevents file fallback.
func LoadAuthorizationPolicy(lookup func(string) (string, bool)) (*AuthorizationPolicy, error) {
	if lookup == nil {
		return nil, authzErr(
			AuthzCodePolicyRequired,
			"authorization execution has no trusted runtime policy.",
			"set a protected authorization policy source independently of cases.",
		)
	}
	if inline, ok := lookup(EnvAuthorizationPolicyJSON); ok {
		return ParseAuthorizationPolicy([]byte(inline))
	}
	path, ok := lookup(EnvAuthorizationPolicyFile)
	if !ok {
		return nil, authzErr(
			AuthzCodePolicyRequired,
			"authorization execution has no trusted runtime policy.",
			"set a protected authorization policy source independently of cases.",
		)
	}
	if path == "" {
		return nil, authzErr(
			AuthzCodePolicyUnreadable,
			"the selected policy file is not a bounded regular file.",
			"point VINTAR_AUTHORIZATION_POLICY_FILE at an operator-controlled JSON file.",
		)
	}
	data, err := policyfile.Read(path, maxRuntimePolicyBytes)
	if err != nil {
		return nil, authzErr(
			AuthzCodePolicyUnreadable,
			"the selected policy file is not a bounded regular file.",
			"point VINTAR_AUTHORIZATION_POLICY_FILE at an operator-controlled JSON file.",
		)
	}
	return ParseAuthorizationPolicy(data)
}

// ParseAuthorizationPolicy validates one bounded strict JSON document against
// the closed Authorization Execution Policy v1 contract without reading any
// credential environment variables.
func ParseAuthorizationPolicy(data []byte) (*AuthorizationPolicy, error) {
	if len(data) == 0 || len(data) > maxRuntimePolicyBytes || !utf8.Valid(data) {
		return nil, authzErr(
			AuthzCodePolicySourceInvalid,
			"the selected policy is empty, invalid UTF-8, or too large.",
			"supply one bounded strict JSON policy.",
		)
	}
	value, err := strictjson.Parse(data)
	if err != nil {
		return nil, authzPolicySchemaErr()
	}
	root, _ := value.(map[string]any)
	if !policyFields(root, "schema_version", "policy_type", "identities", "approvals", "limits") ||
		root["schema_version"] != json.Number("1") || root["policy_type"] != authzPolicyType {
		return nil, authzPolicySchemaErr()
	}

	rawIdentities, ok := root["identities"].([]any)
	if !ok || len(rawIdentities) == 0 || len(rawIdentities) > maxAuthzPolicyEntities {
		return nil, authzPolicySchemaErr()
	}
	identities := make([]AuthorizationPolicyIdentity, 0, len(rawIdentities))
	byID := make(map[string]AuthorizationPolicyIdentity, len(rawIdentities))
	seenEnvVars := make(map[string]struct{}, len(rawIdentities))
	for _, raw := range rawIdentities {
		ident, err := parseAuthzPolicyIdentity(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := byID[ident.identityID]; dup {
			return nil, authzPolicySchemaErr()
		}
		if ident.source != nil {
			envKey := ident.source.envVar
			if runtime.GOOS == "windows" {
				envKey = strings.ToUpper(envKey)
			}
			if _, dupEnv := seenEnvVars[envKey]; dupEnv {
				return nil, authzPolicySchemaErr()
			}
			seenEnvVars[envKey] = struct{}{}
		}
		byID[ident.identityID] = ident
		identities = append(identities, ident)
	}

	rawApprovals, ok := root["approvals"].([]any)
	if !ok || len(rawApprovals) == 0 || len(rawApprovals) > maxAuthzApprovals {
		return nil, authzPolicySchemaErr()
	}
	type approvalKey struct {
		caseID string
		origin Origin
	}
	approvals := make([]AuthorizationCaseApproval, 0, len(rawApprovals))
	seenApprovals := make(map[approvalKey]struct{}, len(rawApprovals))
	for _, raw := range rawApprovals {
		approval, err := parseAuthzCaseApproval(raw, byID)
		if err != nil {
			return nil, err
		}
		key := approvalKey{caseID: approval.caseID, origin: approval.origin}
		if _, dup := seenApprovals[key]; dup {
			return nil, authzPolicySchemaErr()
		}
		seenApprovals[key] = struct{}{}
		approvals = append(approvals, approval)
	}

	limits, ok := parseAuthzPolicyLimits(root["limits"])
	if !ok {
		return nil, authzPolicySchemaErr()
	}

	return &AuthorizationPolicy{
		limits:     limits,
		identities: identities,
		byID:       byID,
		approvals:  approvals,
	}, nil
}

func parseAuthzPolicyIdentity(raw any) (AuthorizationPolicyIdentity, error) {
	item, ok := raw.(map[string]any)
	if !ok {
		return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
	}
	authStr, ok := item["authentication"].(string)
	if !ok {
		return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
	}
	switch authorization.AuthenticationMode(authStr) {
	case authorization.AuthNone:
		if !policyFields(item, "identity_id", "authentication") {
			return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
		}
		id, ok := parseAuthzAlias(item["identity_id"])
		if !ok {
			return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
		}
		return AuthorizationPolicyIdentity{
			identityID:     id,
			authentication: authorization.AuthNone,
		}, nil
	case authorization.AuthRequired:
		fields := []string{"identity_id", "authentication", "credential_kind", "env_var", "header_name"}
		_, hasExpiry := item["expires_at"]
		if hasExpiry {
			fields = append(fields, "expires_at")
		}
		if !policyFields(item, fields...) {
			return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
		}
		id, ok := parseAuthzAlias(item["identity_id"])
		if !ok {
			return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
		}
		kind := policyText(item["credential_kind"], 32)
		envVar := policyText(item["env_var"], 128)
		header := policyText(item["header_name"], 128)
		if !policyEnvVar.MatchString(envVar) || !validPolicyHeader(kind, header) {
			return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
		}
		source := &policyIdentity{
			kind:   kind,
			envVar: envVar,
			header: header,
		}
		if hasExpiry {
			expiry := policyText(item["expires_at"], 64)
			if !policyExpiry.MatchString(expiry) {
				return AuthorizationPolicyIdentity{}, authzPolicyExpiryErr()
			}
			parsed, err := time.Parse(time.RFC3339Nano, expiry)
			if err != nil || parsed.Year() < 1 {
				return AuthorizationPolicyIdentity{}, authzPolicyExpiryErr()
			}
			source.expiry = &parsed
		}
		return AuthorizationPolicyIdentity{
			identityID:     id,
			authentication: authorization.AuthRequired,
			source:         source,
		}, nil
	default:
		return AuthorizationPolicyIdentity{}, authzPolicySchemaErr()
	}
}

func parseAuthzCaseApproval(raw any, identities map[string]AuthorizationPolicyIdentity) (AuthorizationCaseApproval, error) {
	item, ok := raw.(map[string]any)
	if !ok || !policyFields(item, "case_id", "case_sha256", "origin", "environment_class", "operations") {
		return AuthorizationCaseApproval{}, authzPolicySchemaErr()
	}
	caseID, ok := parseAuthzAlias(item["case_id"])
	if !ok {
		return AuthorizationCaseApproval{}, authzPolicySchemaErr()
	}
	digest := policyText(item["case_sha256"], 64)
	if !validPolicyDigest(digest) {
		return AuthorizationCaseApproval{}, authzPolicySchemaErr()
	}
	originText := policyText(item["origin"], 2048)
	if originText == "" {
		return AuthorizationCaseApproval{}, authzPolicyOriginErr()
	}
	origin, err := ParseLoopbackOrigin(originText)
	if err != nil {
		return AuthorizationCaseApproval{}, authzPolicyOriginErr()
	}
	envClass, ok := parseAuthzAlias(item["environment_class"])
	if !ok {
		return AuthorizationCaseApproval{}, authzPolicySchemaErr()
	}

	rawOps, ok := item["operations"].([]any)
	if !ok || len(rawOps) == 0 || len(rawOps) > maxAuthzOperations {
		return AuthorizationCaseApproval{}, authzPolicySchemaErr()
	}
	ops := make([]AuthorizationOperationApproval, 0, len(rawOps))
	seenOpIDs := make(map[string]struct{}, len(rawOps))
	for _, rawOp := range rawOps {
		op, err := parseAuthzOperationApproval(rawOp, identities)
		if err != nil {
			return AuthorizationCaseApproval{}, err
		}
		if _, dup := seenOpIDs[op.operationID]; dup {
			return AuthorizationCaseApproval{}, authzPolicySchemaErr()
		}
		seenOpIDs[op.operationID] = struct{}{}
		ops = append(ops, op)
	}
	return AuthorizationCaseApproval{
		caseID:           caseID,
		caseSHA256:       digest,
		origin:           origin,
		environmentClass: envClass,
		operations:       ops,
	}, nil
}

func parseAuthzOperationApproval(raw any, identities map[string]AuthorizationPolicyIdentity) (AuthorizationOperationApproval, error) {
	item, ok := raw.(map[string]any)
	if !ok || !policyFields(item, "operation_id", "identity_id", "method", "path", "expected") {
		return AuthorizationOperationApproval{}, authzPolicySchemaErr()
	}
	opID, ok := parseAuthzAlias(item["operation_id"])
	if !ok {
		return AuthorizationOperationApproval{}, authzPolicySchemaErr()
	}
	identID, ok := parseAuthzAlias(item["identity_id"])
	if !ok {
		return AuthorizationOperationApproval{}, authzPolicySchemaErr()
	}
	if _, exists := identities[identID]; !exists {
		return AuthorizationOperationApproval{}, authzPolicySchemaErr()
	}
	if policyString(item["method"]) != string(authorization.MethodGET) {
		return AuthorizationOperationApproval{}, authzPolicySchemaErr()
	}
	path, err := parseAuthzPolicyPath(item["path"])
	if err != nil {
		return AuthorizationOperationApproval{}, err
	}
	expectedStr, ok := item["expected"].(string)
	if !ok {
		return AuthorizationOperationApproval{}, authzPolicySchemaErr()
	}
	expected := authorization.Expectation(expectedStr)
	if expected != authorization.ExpectAllow && expected != authorization.ExpectDeny {
		return AuthorizationOperationApproval{}, authzPolicySchemaErr()
	}
	return AuthorizationOperationApproval{
		operationID: opID,
		identityID:  identID,
		method:      authorization.MethodGET,
		path:        path,
		expected:    expected,
	}, nil
}

func parseAuthzPolicyPath(raw any) (string, error) {
	path := policyText(raw, 2048)
	if path == "" {
		return "", authzPolicySchemaErr()
	}
	for i := range len(path) {
		if path[i] >= utf8.RuneSelf {
			return "", authzPolicySchemaErr()
		}
	}
	lower := strings.ToLower(path)
	if !strings.HasPrefix(path, "/") ||
		strings.ContainsAny(path, "?#{}") ||
		strings.Contains(lower, "%7b") ||
		strings.Contains(lower, "%7d") {
		return "", authzErr(
			AuthzCodePolicyPathTemplateUnsupported,
			"an authorization policy operation path is not one literal path.",
			"supply one ASCII path without query, fragment, braces, or encoded braces.",
		)
	}
	dotDecoded := strings.ReplaceAll(lower, "%2e", ".")
	for segment := range strings.SplitSeq(dotDecoded, "/") {
		if segment == "." || segment == ".." {
			return "", authzErr(
				AuthzCodePolicyPathDotSegmentUnsupported,
				"an authorization policy operation path contains a dot segment.",
				"supply one reviewed literal path without raw or percent-encoded dot segments.",
			)
		}
	}
	if !httpurl.ValidPath(path) {
		return "", authzErr(
			AuthzCodePolicyRequestTargetChanged,
			"the request target would differ from the reviewed literal path.",
			"review and approve the byte-preserved normalized literal path instead.",
		)
	}
	return path, nil
}

func parseAuthzPolicyLimits(raw any) (AuthorizationPolicyLimits, bool) {
	item, ok := raw.(map[string]any)
	if !ok || !policyFields(item, "max_requests", "max_requests_per_second", "max_timeout_seconds", "max_response_size") {
		return AuthorizationPolicyLimits{}, false
	}
	maxReqs, reqOK := policyInt(item["max_requests"], maxAuthzRequests)
	maxResp, respOK := policyInt(item["max_response_size"], maxAuthzResponseSize)
	rps, rpsOK := policyNumber(item["max_requests_per_second"], 10.0)
	timeout, timeoutOK := policyNumber(item["max_timeout_seconds"], 60.0)
	if !(reqOK && respOK && rpsOK && timeoutOK) ||
		math.IsNaN(rps) || math.IsInf(rps, 0) ||
		math.IsNaN(timeout) || math.IsInf(timeout, 0) {
		return AuthorizationPolicyLimits{}, false
	}
	return AuthorizationPolicyLimits{
		MaxRequests:          int(maxReqs),
		MaxRequestsPerSecond: rps,
		MaxTimeoutSeconds:    timeout,
		MaxResponseSize:      maxResp,
	}, true
}

func parseAuthzAlias(raw any) (string, bool) {
	s := policyText(raw, 64)
	if s == "" || !authzPolicyAlias.MatchString(s) {
		return "", false
	}
	return s, true
}

func authzPolicySchemaErr() error {
	return authzErr(
		AuthzCodePolicySchemaInvalid,
		"the selected policy does not match authorization_execution v1.",
		"supply explicit approved identities, exact GET operations, literal paths, origins, and bounded limits.",
	)
}

func authzPolicyOriginErr() error {
	return authzErr(
		AuthzCodePolicyOriginInvalid,
		"an authorization policy origin is not an exact loopback HTTP origin with a valid port.",
		"use an exact loopback origin (127.0.0.1 or [::1]) with a port from 1 through 65535, or omit the port to select the scheme default.",
	)
}

func authzPolicyExpiryErr() error {
	return authzErr(
		AuthzCodePolicyExpiryInvalid,
		"an authenticated identity expiry is not an RFC 3339 UTC timestamp.",
		"use a timestamp ending in Z with an explicit date and time, or omit expires_at.",
	)
}

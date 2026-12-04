// Package authorization defines offline, secret-free Authorization Case v1
// contracts and strict validation. It performs no network or filesystem I/O.
package authorization

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"

	"github.com/natori-hrj/vintar/internal/httpurl"
)

const (
	// CaseVersion is the supported Authorization Case schema version.
	CaseVersion int64 = 1
	// CheckType is the fixed check type for Authorization Case v1.
	CheckType = "authorization.access"
	// MaxCaseBytes is the maximum allowed UTF-8 byte length for a case document.
	MaxCaseBytes = 65_536
	// MediaTypeJSON is the only supported response media type in Case v1.
	MediaTypeJSON = "application/json"
)

// Category classifies an explicit authorization regression case.
type Category string

const (
	CategoryIDOR                  Category = "idor"
	CategoryBOLA                  Category = "bola"
	CategoryBFLA                  Category = "bfla"
	CategoryHorizontalEscalation  Category = "horizontal_escalation"
	CategoryVerticalEscalation    Category = "vertical_escalation"
	CategoryBrokenAccessControl   Category = "broken_access_control"
	CategoryTenantIsolation       Category = "tenant_isolation"
	CategoryUnauthenticatedAccess Category = "unauthenticated_access"
)

// AuthenticationMode indicates whether an identity requires credentials.
type AuthenticationMode string

const (
	AuthRequired AuthenticationMode = "required"
	AuthNone     AuthenticationMode = "none"
)

// ControlKind marks an operation as a positive or negative control.
type ControlKind string

const (
	ControlPositive ControlKind = "positive"
	ControlNegative ControlKind = "negative"
)

// Expectation declares the operator-reviewed authorization outcome.
type Expectation string

const (
	ExpectAllow Expectation = "allow"
	ExpectDeny  Expectation = "deny"
)

// Method is the HTTP method for an authorization operation.
type Method string

const (
	MethodGET Method = "GET"
)

// Identity is an immutable, non-secret identity alias declared by a case.
type Identity struct {
	id             string
	label          string
	authentication AuthenticationMode
}

func (i Identity) ID() string                         { return i.id }
func (i Identity) Label() string                      { return i.label }
func (i Identity) Authentication() AuthenticationMode { return i.authentication }

// Format omits identity fields from formatted diagnostics.
func (Identity) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization identity redacted>")
}

// String omits identity fields from casual formatting.
func (Identity) String() string { return "<authorization identity redacted>" }

// Request is an immutable, literal GET request bound to an exact origin.
type Request struct {
	method        Method
	url           string
	allowedOrigin string
	origin        httpurl.Origin
	path          string
}

func (r Request) Method() Method         { return r.method }
func (r Request) URL() string            { return r.url }
func (r Request) AllowedOrigin() string  { return r.allowedOrigin }
func (r Request) Origin() httpurl.Origin { return r.origin }
func (r Request) Path() string           { return r.path }

// Format omits URLs, origins, and paths from formatted diagnostics.
func (Request) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization request redacted>")
}

// String omits URLs, origins, and paths so casual formatting does not leak targets.
func (Request) String() string { return "<authorization request redacted>" }

// Assertions holds immutable, bounded response assertions for one operation.
type Assertions struct {
	statusCodes           []int
	statusCodeIsFloat     []bool
	mediaType             string
	hasMediaType          bool
	requiredJSONPointers  []string
	forbiddenJSONPointers []string
	allowEmptyBody        bool
}

func (a Assertions) StatusCodes() []int {
	return slices.Clone(a.statusCodes)
}

func (a Assertions) MediaType() (string, bool) {
	return a.mediaType, a.hasMediaType
}

func (a Assertions) RequiredJSONPointers() []string {
	return slices.Clone(a.requiredJSONPointers)
}

func (a Assertions) ForbiddenJSONPointers() []string {
	return slices.Clone(a.forbiddenJSONPointers)
}

func (a Assertions) AllowEmptyBody() bool {
	return a.allowEmptyBody
}

// Format omits JSON pointers and assertion details from formatted diagnostics.
func (Assertions) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization assertions redacted>")
}

// String omits JSON pointers and assertion details from casual formatting.
func (Assertions) String() string { return "<authorization assertions redacted>" }

func (a Assertions) clone() Assertions {
	return Assertions{
		statusCodes:           slices.Clone(a.statusCodes),
		mediaType:             a.mediaType,
		hasMediaType:          a.hasMediaType,
		requiredJSONPointers:  slices.Clone(a.requiredJSONPointers),
		forbiddenJSONPointers: slices.Clone(a.forbiddenJSONPointers),
		allowEmptyBody:        a.allowEmptyBody,
	}
}

// Operation is an immutable cell in the reviewed authorization matrix.
type Operation struct {
	id         string
	identityID string
	resourceID string
	control    ControlKind
	expected   Expectation
	request    Request
	assertions Assertions
}

func (o Operation) ID() string             { return o.id }
func (o Operation) IdentityID() string     { return o.identityID }
func (o Operation) ResourceID() string     { return o.resourceID }
func (o Operation) Control() ControlKind   { return o.control }
func (o Operation) Expected() Expectation  { return o.expected }
func (o Operation) Request() Request       { return o.request }
func (o Operation) Assertions() Assertions { return o.assertions.clone() }

// Format omits operation targets and assertions from formatted diagnostics.
func (Operation) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization operation redacted>")
}

// String omits operation targets and assertions from casual formatting.
func (Operation) String() string { return "<authorization operation redacted>" }

func (o Operation) clone() Operation {
	o.assertions = o.assertions.clone()
	return o
}

// Case is an immutable, validated Authorization Case v1 document.
type Case struct {
	version          int64
	versionIsFloat   bool
	id               string
	checkType        string
	category         Category
	environmentClass string
	identities       []Identity
	operations       []Operation
	digest           [sha256.Size]byte
}

func (c Case) Version() int64           { return c.version }
func (c Case) ID() string               { return c.id }
func (c Case) Type() string             { return c.checkType }
func (c Case) Category() Category       { return c.category }
func (c Case) EnvironmentClass() string { return c.environmentClass }

func (c Case) Identities() []Identity {
	return slices.Clone(c.identities)
}

func (c Case) Operations() []Operation {
	if c.operations == nil {
		return nil
	}
	out := make([]Operation, len(c.operations))
	for i, op := range c.operations {
		out[i] = op.clone()
	}
	return out
}

// SHA256 returns the lowercase hex SHA-256 digest of the canonical case JSON.
func (c Case) SHA256() string {
	return hex.EncodeToString(c.digest[:])
}

// SHA256Bytes returns the raw SHA-256 digest bytes of the canonical case JSON.
func (c Case) SHA256Bytes() [sha256.Size]byte {
	return c.digest
}

// Format omits targets, paths, and assertions from formatted diagnostics.
func (Case) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<authorization case redacted>")
}

// String omits targets and paths so casual formatting does not leak case URLs.
func (Case) String() string { return "<authorization case redacted>" }

// Package sqliprofile defines versioned, deterministic SQLi probe profiles for
// offline GET/query Case Schema v2 generation. It performs no file,
// environment, or network I/O and grants no execution authority.
package sqliprofile

import (
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/decision"
)

const (
	// CurrentVersion is the current supported probe profile version.
	CurrentVersion = 1

	maxProbeRunes = 512

	budgetBoolean int64 = 6
	budgetError   int64 = 4
	budgetTime    int64 = 9

	minRPS     = 0.1
	maxRPS     = 10.0
	minTimeout = 0.1
	maxTimeout = 60.0

	minExpectedDelay     = 0.25
	maxExpectedDelay     = 2.0
	minTimeTimeoutMargin = 0.5
	maxTimeTimeout       = 8.0
	maxTimeDeadline      = 120.0

	timeRepetitions = 3

	defaultRPS         = 2.0
	defaultTimeout     = 5.0
	defaultTimeDelay   = 0.5
	defaultTimeTimeout = 2.0
)

// Content-free diagnostics: never echo supplied profile names, baselines,
// payloads, or secrets.
var (
	ErrInvalidProfileID    = errors.New("invalid probe profile identifier")
	ErrUnsupportedDialect  = errors.New("unsupported SQL dialect for probe profile")
	ErrUnsupportedContext  = errors.New("unsupported SQL syntax context for probe profile")
	ErrUnsupportedVersion  = errors.New("unsupported probe profile version")
	ErrUnknownProfile      = errors.New("unknown probe profile")
	ErrUnsupportedCheck    = errors.New("unsupported check type for probe profile")
	ErrInvalidMode         = errors.New("invalid injection mode")
	ErrInvalidBaseline     = errors.New("invalid baseline value for probe profile")
	ErrInvalidProbe        = errors.New("invalid probe payload")
	ErrDuplicateProbes     = errors.New("probe payloads must be distinct")
	ErrProbeEqualsBaseline = errors.New("replacement probe equals reviewed baseline")
	ErrErrorSignatureProbe = errors.New("error probe matches a registered error signature")
	ErrInvalidLimits       = errors.New("probe limits are outside Case Schema v2 bounds")
	ErrInvalidBudget       = errors.New("request budget does not match check requirements")
	ErrInvalidSignatures   = errors.New("error signature allowlist is invalid")
	ErrInvalidTimeSchedule = errors.New("timing schedule is invalid for limits")
)

// Check identifies a supported SQLi check type in Case Schema v2.
type Check string

const (
	CheckBoolean Check = "sqli.boolean"
	CheckError   Check = "sqli.error"
	CheckTime    Check = "sqli.time"
)

// Dialect identifies an explicit SQL dialect. Dialects are never guessed.
type Dialect string

const (
	DialectMySQL      Dialect = "mysql"
	DialectPostgreSQL Dialect = "postgresql"
	DialectSQLite     Dialect = "sqlite"
)

// Context identifies an explicit SQL syntax context for a query parameter.
type Context string

const (
	ContextStringQuoted Context = "string-quoted"
	ContextNumeric      Context = "numeric"
)

// InjectionMode matches Case Schema v2 query injection modes.
type InjectionMode string

const (
	ModeAppend  InjectionMode = "append"
	ModeReplace InjectionMode = "replace"
)

// Ref uniquely identifies a versioned SQLi probe profile.
type Ref struct {
	Dialect Dialect
	Context Context
	Version int
}

// ID returns the canonical versioned identifier "<dialect>.<context>.v<version>".
func (r Ref) ID() string {
	return string(r.Dialect) + "." + string(r.Context) + ".v" + strconv.Itoa(r.Version)
}

// ParseID parses an explicit versioned profile identifier without guessing
// defaults or normalizing case.
func ParseID(id string) (Ref, error) {
	parts := strings.Split(id, ".")
	if len(parts) != 3 {
		return Ref{}, ErrInvalidProfileID
	}
	dialect, context, rawVersion := parts[0], parts[1], parts[2]
	if !strings.HasPrefix(rawVersion, "v") {
		return Ref{}, ErrInvalidProfileID
	}
	digits := rawVersion[1:]
	if len(digits) == 0 || (len(digits) > 1 && digits[0] == '0') {
		return Ref{}, ErrInvalidProfileID
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return Ref{}, ErrInvalidProfileID
		}
	}
	version, err := strconv.Atoi(digits)
	if err != nil || version < 1 {
		return Ref{}, ErrInvalidProfileID
	}
	ref := Ref{
		Dialect: Dialect(dialect),
		Context: Context(context),
		Version: version,
	}
	if err := validateRefParts(ref); err != nil {
		return Ref{}, err
	}
	return ref, nil
}

func validateRefParts(ref Ref) error {
	switch ref.Dialect {
	case DialectMySQL, DialectPostgreSQL, DialectSQLite:
	default:
		return ErrUnsupportedDialect
	}
	switch ref.Context {
	case ContextStringQuoted, ContextNumeric:
	default:
		return ErrUnsupportedContext
	}
	if ref.Version != CurrentVersion {
		return ErrUnsupportedVersion
	}
	return nil
}

// BooleanProbes holds Case Schema v2 Boolean check probe payloads.
type BooleanProbes struct {
	TruePayload  string
	FalsePayload string
}

// ErrorProbes holds Case Schema v2 Error check probe payloads.
type ErrorProbes struct {
	ErrorPayload string
}

// TimeProbes holds Case Schema v2 Time check probe payloads and delay.
type TimeProbes struct {
	DelayPayload         string
	ControlPayload       string
	ExpectedDelaySeconds float64
}

// Probes holds the check-specific Case Schema v2 [probes] values. Exactly one
// field is non-nil in a valid expansion.
type Probes struct {
	Boolean *BooleanProbes
	Error   *ErrorProbes
	Time    *TimeProbes
}

// Limits holds the Case Schema v2 [limits] values.
type Limits struct {
	MaxRequests       int64
	RequestsPerSecond float64
	TimeoutSeconds    float64
}

// TimeSchedule records the runner timing schedule parameters derived from a
// Time profile expansion.
type TimeSchedule struct {
	Repetitions            int
	MinimumDeadlineSeconds float64
}

// Expansion is one deterministic, validated Case Schema v2 [probes] and
// [limits] expansion for a single (profile, check, mode, baseline) unit.
type Expansion struct {
	ProfileID       string
	ProfileVersion  int
	Dialect         Dialect
	Context         Context
	Check           Check
	InjectionMode   InjectionMode
	Probes          Probes
	Limits          Limits
	ErrorSignatures []decision.Signature
	TimeSchedule    *TimeSchedule
}

type profileSpec struct {
	ref             Ref
	booleanSuffixes [2]string // [true, false]
	errorSuffix     string
	timeSuffixes    *[2]string // [delay, control]; nil when time check is unsupported
	timeDelay       float64
	errorSignatures []decision.Signature
}

// Profile is an immutable, versioned SQLi probe profile definition.
type Profile struct {
	spec *profileSpec
}

var (
	mysqlStringTime = [2]string{
		"' AND IF(1=1,SLEEP(0.5),0)-- ",
		"' AND IF(1=2,SLEEP(0.5),0)-- ",
	}
	mysqlNumericTime = [2]string{
		" AND IF(1=1,SLEEP(0.5),0)-- ",
		" AND IF(1=2,SLEEP(0.5),0)-- ",
	}
	postgresStringTime = [2]string{
		"' AND (SELECT COUNT(*) FROM pg_sleep(0.5))=1-- ",
		"' AND (SELECT COUNT(*) FROM pg_sleep(0))=1-- ",
	}
	postgresNumericTime = [2]string{
		" AND (SELECT COUNT(*) FROM pg_sleep(0.5))=1-- ",
		" AND (SELECT COUNT(*) FROM pg_sleep(0))=1-- ",
	}

	catalog = map[Ref]*profileSpec{
		{Dialect: DialectMySQL, Context: ContextNumeric, Version: CurrentVersion}: {
			ref:             Ref{Dialect: DialectMySQL, Context: ContextNumeric, Version: CurrentVersion},
			booleanSuffixes: [2]string{" AND 1=1-- ", " AND 1=2-- "},
			errorSuffix:     ")",
			timeSuffixes:    &mysqlNumericTime,
			timeDelay:       defaultTimeDelay,
			errorSignatures: []decision.Signature{{DBMS: "mysql", ID: "mysql_syntax_error_1064"}},
		},
		{Dialect: DialectMySQL, Context: ContextStringQuoted, Version: CurrentVersion}: {
			ref:             Ref{Dialect: DialectMySQL, Context: ContextStringQuoted, Version: CurrentVersion},
			booleanSuffixes: [2]string{"' AND 1=1-- ", "' AND 1=2-- "},
			errorSuffix:     "'",
			timeSuffixes:    &mysqlStringTime,
			timeDelay:       defaultTimeDelay,
			errorSignatures: []decision.Signature{{DBMS: "mysql", ID: "mysql_syntax_error_1064"}},
		},
		{Dialect: DialectPostgreSQL, Context: ContextNumeric, Version: CurrentVersion}: {
			ref:             Ref{Dialect: DialectPostgreSQL, Context: ContextNumeric, Version: CurrentVersion},
			booleanSuffixes: [2]string{" AND 1=1-- ", " AND 1=2-- "},
			errorSuffix:     ")",
			timeSuffixes:    &postgresNumericTime,
			timeDelay:       defaultTimeDelay,
			errorSignatures: []decision.Signature{{DBMS: "postgresql", ID: "postgresql_syntax_error"}},
		},
		{Dialect: DialectPostgreSQL, Context: ContextStringQuoted, Version: CurrentVersion}: {
			ref:             Ref{Dialect: DialectPostgreSQL, Context: ContextStringQuoted, Version: CurrentVersion},
			booleanSuffixes: [2]string{"' AND 1=1-- ", "' AND 1=2-- "},
			errorSuffix:     "'",
			timeSuffixes:    &postgresStringTime,
			timeDelay:       defaultTimeDelay,
			errorSignatures: []decision.Signature{{DBMS: "postgresql", ID: "postgresql_syntax_error"}},
		},
		{Dialect: DialectSQLite, Context: ContextNumeric, Version: CurrentVersion}: {
			ref:             Ref{Dialect: DialectSQLite, Context: ContextNumeric, Version: CurrentVersion},
			booleanSuffixes: [2]string{" AND 1=1-- ", " AND 1=2-- "},
			errorSuffix:     ")",
			errorSignatures: []decision.Signature{{DBMS: "sqlite", ID: "sqlite_operational_syntax"}},
		},
		{Dialect: DialectSQLite, Context: ContextStringQuoted, Version: CurrentVersion}: {
			ref:             Ref{Dialect: DialectSQLite, Context: ContextStringQuoted, Version: CurrentVersion},
			booleanSuffixes: [2]string{"' AND 1=1-- ", "' AND 1=2-- "},
			errorSuffix:     "'",
			errorSignatures: []decision.Signature{{DBMS: "sqlite", ID: "sqlite_operational_syntax"}},
		},
	}
)

// Lookup resolves a profile from its canonical versioned identifier.
func Lookup(id string) (Profile, error) {
	ref, err := ParseID(id)
	if err != nil {
		return Profile{}, err
	}
	return Resolve(ref)
}

// Resolve resolves a profile from its explicit typed reference.
func Resolve(ref Ref) (Profile, error) {
	if err := validateRefParts(ref); err != nil {
		return Profile{}, err
	}
	spec, ok := catalog[ref]
	if !ok {
		return Profile{}, ErrUnknownProfile
	}
	return Profile{spec: spec}, nil
}

// SupportedIDs returns all registered profile identifiers in lexicographical order.
func SupportedIDs() []string {
	ids := make([]string, 0, len(catalog))
	for ref := range catalog {
		ids = append(ids, ref.ID())
	}
	slices.Sort(ids)
	return ids
}

// MinimumBudget returns the exact runner request budget required for a check.
func MinimumBudget(check Check) (int64, error) {
	switch check {
	case CheckBoolean:
		return budgetBoolean, nil
	case CheckError:
		return budgetError, nil
	case CheckTime:
		return budgetTime, nil
	default:
		return 0, ErrUnsupportedCheck
	}
}

// TimeMinimumDeadlineSeconds returns the minimum timing deadline in seconds
// required to complete the 9-request timing schedule under limits.
func TimeMinimumDeadlineSeconds(limits Limits) float64 {
	return float64(budgetTime)*limits.TimeoutSeconds + float64(budgetTime-1)/limits.RequestsPerSecond
}

// ID returns the canonical profile identifier, or empty for a zero Profile.
func (p Profile) ID() string {
	if p.spec == nil {
		return ""
	}
	return p.spec.ref.ID()
}

// Ref returns the profile's typed reference.
func (p Profile) Ref() Ref {
	if p.spec == nil {
		return Ref{}
	}
	return p.spec.ref
}

// Dialect returns the profile's explicit SQL dialect.
func (p Profile) Dialect() Dialect {
	if p.spec == nil {
		return ""
	}
	return p.spec.ref.Dialect
}

// Context returns the profile's explicit SQL syntax context.
func (p Profile) Context() Context {
	if p.spec == nil {
		return ""
	}
	return p.spec.ref.Context
}

// Version returns the profile's explicit version number.
func (p Profile) Version() int {
	if p.spec == nil {
		return 0
	}
	return p.spec.ref.Version
}

// SupportsCheck reports whether the profile supports check without guessing.
func (p Profile) SupportsCheck(check Check) bool {
	if p.spec == nil {
		return false
	}
	switch check {
	case CheckBoolean, CheckError:
		return true
	case CheckTime:
		return p.spec.timeSuffixes != nil
	default:
		return false
	}
}

// SupportedChecks returns supported check types in canonical unit order:
// sqli.boolean, sqli.error, then sqli.time.
func (p Profile) SupportedChecks() []Check {
	if p.spec == nil {
		return nil
	}
	checks := []Check{CheckBoolean, CheckError}
	if p.spec.timeSuffixes != nil {
		checks = append(checks, CheckTime)
	}
	return checks
}

// ErrorSignatures returns a defensive copy of the allowlisted error signatures
// for this profile's SQL dialect.
func (p Profile) ErrorSignatures() []decision.Signature {
	if p.spec == nil {
		return nil
	}
	return append([]decision.Signature(nil), p.spec.errorSignatures...)
}

// Expand deterministically produces Case Schema v2 [probes] and [limits] for
// one generation unit. In append mode probes are suffixes appended at runtime;
// in replace mode probes prefix the reviewed baseline so baseline-preserving
// predicates remain valid SQL.
func (p Profile) Expand(check Check, mode InjectionMode, baseline string) (Expansion, error) {
	if p.spec == nil {
		return Expansion{}, ErrUnknownProfile
	}
	if mode != ModeAppend && mode != ModeReplace {
		return Expansion{}, ErrInvalidMode
	}
	if !utf8.ValidString(baseline) {
		return Expansion{}, ErrInvalidBaseline
	}
	if p.spec.ref.Context == ContextNumeric && baseline == "" {
		return Expansion{}, ErrInvalidBaseline
	}
	if !p.SupportsCheck(check) {
		return Expansion{}, ErrUnsupportedCheck
	}

	materialize := func(suffix string) string {
		if mode == ModeReplace {
			return baseline + suffix
		}
		return suffix
	}

	exp := Expansion{
		ProfileID:      p.spec.ref.ID(),
		ProfileVersion: p.spec.ref.Version,
		Dialect:        p.spec.ref.Dialect,
		Context:        p.spec.ref.Context,
		Check:          check,
		InjectionMode:  mode,
	}

	switch check {
	case CheckBoolean:
		exp.Probes = Probes{
			Boolean: &BooleanProbes{
				TruePayload:  materialize(p.spec.booleanSuffixes[0]),
				FalsePayload: materialize(p.spec.booleanSuffixes[1]),
			},
		}
		exp.Limits = Limits{
			MaxRequests:       budgetBoolean,
			RequestsPerSecond: defaultRPS,
			TimeoutSeconds:    defaultTimeout,
		}
	case CheckError:
		payload := materialize(p.spec.errorSuffix)
		if mode == ModeAppend && ContainsRegisteredErrorSignature(baseline+payload) {
			return Expansion{}, ErrErrorSignatureProbe
		}
		exp.Probes = Probes{
			Error: &ErrorProbes{
				ErrorPayload: payload,
			},
		}
		exp.Limits = Limits{
			MaxRequests:       budgetError,
			RequestsPerSecond: defaultRPS,
			TimeoutSeconds:    defaultTimeout,
		}
		exp.ErrorSignatures = p.ErrorSignatures()
	case CheckTime:
		exp.Probes = Probes{
			Time: &TimeProbes{
				DelayPayload:         materialize(p.spec.timeSuffixes[0]),
				ControlPayload:       materialize(p.spec.timeSuffixes[1]),
				ExpectedDelaySeconds: p.spec.timeDelay,
			},
		}
		exp.Limits = Limits{
			MaxRequests:       budgetTime,
			RequestsPerSecond: defaultRPS,
			TimeoutSeconds:    defaultTimeTimeout,
		}
		exp.TimeSchedule = &TimeSchedule{
			Repetitions:            timeRepetitions,
			MinimumDeadlineSeconds: TimeMinimumDeadlineSeconds(exp.Limits),
		}
	default:
		return Expansion{}, ErrUnsupportedCheck
	}

	if err := ValidateExpansion(exp, baseline); err != nil {
		return Expansion{}, err
	}
	return exp, nil
}

// ValidateExpansion verifies that an Expansion satisfies every Case Schema v2
// probe, limit, budget, baseline, and allowlist invariant.
func ValidateExpansion(exp Expansion, baseline string) error {
	ref := Ref{Dialect: exp.Dialect, Context: exp.Context, Version: exp.ProfileVersion}
	profile, err := Resolve(ref)
	if err != nil {
		return err
	}
	if exp.ProfileID != profile.ID() {
		return ErrInvalidProfileID
	}
	if exp.InjectionMode != ModeAppend && exp.InjectionMode != ModeReplace {
		return ErrInvalidMode
	}
	if !utf8.ValidString(baseline) {
		return ErrInvalidBaseline
	}
	if exp.Context == ContextNumeric && baseline == "" {
		return ErrInvalidBaseline
	}
	if !profile.SupportsCheck(exp.Check) {
		return ErrUnsupportedCheck
	}

	budget, err := MinimumBudget(exp.Check)
	if err != nil {
		return err
	}
	if exp.Limits.MaxRequests != budget {
		return ErrInvalidBudget
	}
	if !finiteInRange(exp.Limits.RequestsPerSecond, minRPS, maxRPS) ||
		!finiteInRange(exp.Limits.TimeoutSeconds, minTimeout, maxTimeout) {
		return ErrInvalidLimits
	}

	switch exp.Check {
	case CheckBoolean:
		if exp.Probes.Boolean == nil || exp.Probes.Error != nil || exp.Probes.Time != nil {
			return ErrInvalidProbe
		}
		if len(exp.ErrorSignatures) != 0 || exp.TimeSchedule != nil {
			return ErrInvalidProbe
		}
		b := exp.Probes.Boolean
		if !validProbeText(b.TruePayload) || !validProbeText(b.FalsePayload) {
			return ErrInvalidProbe
		}
		if b.TruePayload == b.FalsePayload {
			return ErrDuplicateProbes
		}
		if exp.InjectionMode == ModeReplace && (b.TruePayload == baseline || b.FalsePayload == baseline) {
			return ErrProbeEqualsBaseline
		}
	case CheckError:
		if exp.Probes.Error == nil || exp.Probes.Boolean != nil || exp.Probes.Time != nil {
			return ErrInvalidProbe
		}
		if exp.TimeSchedule != nil {
			return ErrInvalidProbe
		}
		e := exp.Probes.Error
		if !validProbeText(e.ErrorPayload) {
			return ErrInvalidProbe
		}
		if exp.InjectionMode == ModeReplace && e.ErrorPayload == baseline {
			return ErrProbeEqualsBaseline
		}
		if ContainsRegisteredErrorSignature(e.ErrorPayload) {
			return ErrErrorSignatureProbe
		}
		if err := validateAllowlistedSignatures(exp.Dialect, exp.ErrorSignatures); err != nil {
			return err
		}
	case CheckTime:
		if exp.Probes.Time == nil || exp.Probes.Boolean != nil || exp.Probes.Error != nil {
			return ErrInvalidProbe
		}
		if len(exp.ErrorSignatures) != 0 {
			return ErrInvalidProbe
		}
		t := exp.Probes.Time
		if !validProbeText(t.DelayPayload) || !validProbeText(t.ControlPayload) {
			return ErrInvalidProbe
		}
		if t.DelayPayload == t.ControlPayload {
			return ErrDuplicateProbes
		}
		if exp.InjectionMode == ModeReplace && (t.DelayPayload == baseline || t.ControlPayload == baseline) {
			return ErrProbeEqualsBaseline
		}
		if !finiteInRange(t.ExpectedDelaySeconds, minExpectedDelay, maxExpectedDelay) {
			return ErrInvalidLimits
		}
		if !finiteInRange(exp.Limits.TimeoutSeconds, t.ExpectedDelaySeconds+minTimeTimeoutMargin, maxTimeTimeout) {
			return ErrInvalidLimits
		}
		requiredDeadline := TimeMinimumDeadlineSeconds(exp.Limits)
		if exp.TimeSchedule == nil ||
			exp.TimeSchedule.Repetitions != timeRepetitions ||
			!finiteInRange(exp.TimeSchedule.MinimumDeadlineSeconds, requiredDeadline, maxTimeDeadline) {
			return ErrInvalidTimeSchedule
		}
	default:
		return ErrUnsupportedCheck
	}

	return nil
}

func validateAllowlistedSignatures(dialect Dialect, signatures []decision.Signature) error {
	if len(signatures) == 0 {
		return ErrInvalidSignatures
	}
	seen := make(map[decision.Signature]struct{}, len(signatures))
	for _, sig := range signatures {
		if !decision.KnownSignature(sig) || sig.DBMS != string(dialect) {
			return ErrInvalidSignatures
		}
		if _, dup := seen[sig]; dup {
			return ErrInvalidSignatures
		}
		seen[sig] = struct{}{}
	}
	return nil
}

func validProbeText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	count := utf8.RuneCountInString(value)
	if count < 1 || count > maxProbeRunes {
		return false
	}
	for _, r := range value {
		if !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z) {
			return false
		}
	}
	return true
}

func finiteInRange(value, low, high float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && low <= value && value <= high
}

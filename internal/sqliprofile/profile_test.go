package sqliprofile

import (
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/decision"
)

func TestSupportedIDsAndRoundTrip(t *testing.T) {
	want := []string{
		"mysql.numeric.v1",
		"mysql.string-quoted.v1",
		"postgresql.numeric.v1",
		"postgresql.string-quoted.v1",
		"sqlite.numeric.v1",
		"sqlite.string-quoted.v1",
	}
	got := SupportedIDs()
	if !slices.Equal(got, want) {
		t.Fatalf("SupportedIDs() = %v; want %v", got, want)
	}
	for _, id := range got {
		profile, err := Lookup(id)
		if err != nil {
			t.Fatalf("Lookup(%q): %v", id, err)
		}
		if profile.ID() != id || profile.Version() != CurrentVersion {
			t.Fatalf("unexpected profile metadata: id=%q version=%d", profile.ID(), profile.Version())
		}
		resolved, err := Resolve(profile.Ref())
		if err != nil || resolved.ID() != id {
			t.Fatalf("Resolve(%+v) = %q, %v; want %q", profile.Ref(), resolved.ID(), err, id)
		}
	}
}

func TestParseIDAndResolveRejections(t *testing.T) {
	cases := []struct {
		name    string
		id      string
		wantErr error
	}{
		{"empty", "", ErrInvalidProfileID},
		{"unversioned", "mysql.string-quoted", ErrInvalidProfileID},
		{"acceptance vector id", "acceptance-v1", ErrInvalidProfileID},
		{"extra segment", "mysql.string-quoted.v1.extra", ErrInvalidProfileID},
		{"missing v prefix", "mysql.string-quoted.1", ErrInvalidProfileID},
		{"leading zero version", "mysql.string-quoted.v01", ErrInvalidProfileID},
		{"zero version", "mysql.string-quoted.v0", ErrInvalidProfileID},
		{"negative version", "mysql.string-quoted.v-1", ErrInvalidProfileID},
		{"non-digit version", "mysql.string-quoted.v1a", ErrInvalidProfileID},
		{"uppercase dialect", "MySQL.string-quoted.v1", ErrUnsupportedDialect},
		{"generic dialect never guessed", "generic.string-quoted.v1", ErrUnsupportedDialect},
		{"auto dialect never guessed", "auto.string-quoted.v1", ErrUnsupportedDialect},
		{"unsupported mssql dialect", "mssql.string-quoted.v1", ErrUnsupportedDialect},
		{"unsupported oracle dialect", "oracle.string-quoted.v1", ErrUnsupportedDialect},
		{"unsupported context", "mysql.double-quoted.v1", ErrUnsupportedContext},
		{"unsupported version v2", "mysql.string-quoted.v2", ErrUnsupportedVersion},
		{"whitespace around id", " mysql.string-quoted.v1 ", ErrInvalidProfileID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Lookup(tc.id)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Lookup(%q) err = %v; want %v", tc.id, err, tc.wantErr)
			}
		})
	}

	if _, err := Resolve(Ref{Dialect: DialectMySQL, Context: ContextNumeric, Version: 0}); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("Resolve(version 0) err = %v; want %v", err, ErrUnsupportedVersion)
	}
	var zero Profile
	if zero.ID() != "" || zero.Version() != 0 || zero.SupportsCheck(CheckBoolean) || zero.SupportedChecks() != nil || zero.ErrorSignatures() != nil {
		t.Fatal("zero Profile exposed non-empty metadata")
	}
	if _, err := zero.Expand(CheckBoolean, ModeAppend, "sample"); !errors.Is(err, ErrUnknownProfile) {
		t.Fatalf("zero.Expand() err = %v; want %v", err, ErrUnknownProfile)
	}
}

func TestProfileExpandNormalAndDeterminism(t *testing.T) {
	tests := []struct {
		id       string
		check    Check
		mode     InjectionMode
		baseline string
		wantReq  int64
	}{
		{"mysql.string-quoted.v1", CheckBoolean, ModeAppend, "sample", 6},
		{"mysql.string-quoted.v1", CheckError, ModeAppend, "sample", 4},
		{"mysql.string-quoted.v1", CheckTime, ModeAppend, "sample", 9},
		{"mysql.string-quoted.v1", CheckBoolean, ModeReplace, "café", 6},
		{"mysql.string-quoted.v1", CheckError, ModeReplace, "café", 4},
		{"mysql.string-quoted.v1", CheckTime, ModeReplace, "café", 9},
		{"mysql.string-quoted.v1", CheckBoolean, ModeReplace, "", 6},
		{"mysql.numeric.v1", CheckBoolean, ModeAppend, "42", 6},
		{"mysql.numeric.v1", CheckError, ModeAppend, "42", 4},
		{"mysql.numeric.v1", CheckTime, ModeAppend, "42", 9},
		{"mysql.numeric.v1", CheckBoolean, ModeReplace, "42", 6},
		{"mysql.numeric.v1", CheckError, ModeReplace, "42", 4},
		{"mysql.numeric.v1", CheckTime, ModeReplace, "42", 9},
		{"postgresql.string-quoted.v1", CheckBoolean, ModeAppend, "sample", 6},
		{"postgresql.string-quoted.v1", CheckError, ModeAppend, "sample", 4},
		{"postgresql.string-quoted.v1", CheckTime, ModeAppend, "sample", 9},
		{"postgresql.numeric.v1", CheckBoolean, ModeReplace, "7", 6},
		{"postgresql.numeric.v1", CheckError, ModeReplace, "7", 4},
		{"postgresql.numeric.v1", CheckTime, ModeReplace, "7", 9},
		{"sqlite.string-quoted.v1", CheckBoolean, ModeAppend, "sample", 6},
		{"sqlite.string-quoted.v1", CheckError, ModeAppend, "sample", 4},
		{"sqlite.numeric.v1", CheckBoolean, ModeReplace, "1", 6},
		{"sqlite.numeric.v1", CheckError, ModeReplace, "1", 4},
	}

	for _, tc := range tests {
		name := tc.id + "/" + string(tc.check) + "/" + string(tc.mode)
		t.Run(name, func(t *testing.T) {
			profile, err := Lookup(tc.id)
			if err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			first, err := profile.Expand(tc.check, tc.mode, tc.baseline)
			if err != nil {
				t.Fatalf("Expand: %v", err)
			}
			second, err := profile.Expand(tc.check, tc.mode, tc.baseline)
			if err != nil {
				t.Fatalf("second Expand: %v", err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatalf("Expand is not deterministic: %+v vs %+v", first, second)
			}
			if first.Limits.MaxRequests != tc.wantReq {
				t.Fatalf("MaxRequests = %d; want %d", first.Limits.MaxRequests, tc.wantReq)
			}
			budget, err := MinimumBudget(tc.check)
			if err != nil || budget != tc.wantReq {
				t.Fatalf("MinimumBudget(%s) = %d, %v; want %d", tc.check, budget, err, tc.wantReq)
			}
			if tc.mode == ModeReplace {
				switch tc.check {
				case CheckBoolean:
					if !strings.HasPrefix(first.Probes.Boolean.TruePayload, tc.baseline) ||
						!strings.HasPrefix(first.Probes.Boolean.FalsePayload, tc.baseline) {
						t.Fatal("replace Boolean probes must preserve reviewed baseline prefix")
					}
				case CheckError:
					if !strings.HasPrefix(first.Probes.Error.ErrorPayload, tc.baseline) {
						t.Fatal("replace Error probe must preserve reviewed baseline prefix")
					}
				case CheckTime:
					if !strings.HasPrefix(first.Probes.Time.DelayPayload, tc.baseline) ||
						!strings.HasPrefix(first.Probes.Time.ControlPayload, tc.baseline) {
						t.Fatal("replace Time probes must preserve reviewed baseline prefix")
					}
				}
			}
		})
	}
}

func TestProfileExpandBoundariesAndRejections(t *testing.T) {
	mysqlStr, err := Lookup("mysql.string-quoted.v1")
	if err != nil {
		t.Fatal(err)
	}
	mysqlNum, err := Lookup("mysql.numeric.v1")
	if err != nil {
		t.Fatal(err)
	}
	sqliteStr, err := Lookup("sqlite.string-quoted.v1")
	if err != nil {
		t.Fatal(err)
	}
	sqliteNum, err := Lookup("sqlite.numeric.v1")
	if err != nil {
		t.Fatal(err)
	}

	// SQLite does not support Time checks and must never guess another dialect.
	for _, p := range []Profile{sqliteStr, sqliteNum} {
		if p.SupportsCheck(CheckTime) {
			t.Fatalf("%s unexpectedly reports Time support", p.ID())
		}
		if _, err := p.Expand(CheckTime, ModeAppend, "1"); !errors.Is(err, ErrUnsupportedCheck) {
			t.Fatalf("%s Expand(CheckTime) err = %v; want %v", p.ID(), err, ErrUnsupportedCheck)
		}
	}

	// Boundary: exact 512-rune replacement error probe succeeds; 513 runes fails.
	exactBaseline := strings.Repeat("a", maxProbeRunes-1)
	if _, err := mysqlStr.Expand(CheckError, ModeReplace, exactBaseline); err != nil {
		t.Fatalf("512-rune replacement error probe should succeed: %v", err)
	}
	tooLongBaseline := strings.Repeat("a", maxProbeRunes)
	if _, err := mysqlStr.Expand(CheckError, ModeReplace, tooLongBaseline); !errors.Is(err, ErrInvalidProbe) {
		t.Fatalf("513-rune replacement error probe err = %v; want %v", err, ErrInvalidProbe)
	}

	cases := []struct {
		name     string
		profile  Profile
		check    Check
		mode     InjectionMode
		baseline string
		wantErr  error
	}{
		{"unsupported check", mysqlStr, Check("sqli.union"), ModeAppend, "sample", ErrUnsupportedCheck},
		{"invalid mode", mysqlStr, CheckBoolean, InjectionMode("prepend"), "sample", ErrInvalidMode},
		{"invalid utf8 baseline", mysqlStr, CheckBoolean, ModeAppend, string([]byte{0xff}), ErrInvalidBaseline},
		{"empty numeric baseline append", mysqlNum, CheckBoolean, ModeAppend, "", ErrInvalidBaseline},
		{"empty numeric baseline replace", mysqlNum, CheckBoolean, ModeReplace, "", ErrInvalidBaseline},
		{"control char in replace baseline", mysqlStr, CheckBoolean, ModeReplace, "bad\nline", ErrInvalidProbe},
		{"baseline triggers error signature replace", mysqlStr, CheckError, ModeReplace, "SQLSTATE[42000] 1064", ErrErrorSignatureProbe},
		{"baseline triggers error signature append", mysqlStr, CheckError, ModeAppend, "SQLSTATE[42000] 1064", ErrErrorSignatureProbe},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.profile.Expand(tc.check, tc.mode, tc.baseline)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Expand err = %v; want %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidateExpansionRejections(t *testing.T) {
	mysqlStr, err := Lookup("mysql.string-quoted.v1")
	if err != nil {
		t.Fatal(err)
	}
	boolExp, err := mysqlStr.Expand(CheckBoolean, ModeReplace, "sample")
	if err != nil {
		t.Fatal(err)
	}
	errExp, err := mysqlStr.Expand(CheckError, ModeReplace, "sample")
	if err != nil {
		t.Fatal(err)
	}
	timeExp, err := mysqlStr.Expand(CheckTime, ModeReplace, "sample")
	if err != nil {
		t.Fatal(err)
	}

	cloneBool := func(mutate func(*Expansion)) Expansion {
		e := boolExp
		b := *boolExp.Probes.Boolean
		e.Probes.Boolean = &b
		mutate(&e)
		return e
	}
	cloneErr := func(mutate func(*Expansion)) Expansion {
		e := errExp
		ep := *errExp.Probes.Error
		e.Probes.Error = &ep
		e.ErrorSignatures = append([]decision.Signature(nil), errExp.ErrorSignatures...)
		mutate(&e)
		return e
	}
	cloneTime := func(mutate func(*Expansion)) Expansion {
		e := timeExp
		tp := *timeExp.Probes.Time
		ts := *timeExp.TimeSchedule
		e.Probes.Time = &tp
		e.TimeSchedule = &ts
		mutate(&e)
		return e
	}

	cases := []struct {
		name     string
		exp      Expansion
		baseline string
		wantErr  error
	}{
		{"mismatched profile id", cloneBool(func(e *Expansion) { e.ProfileID = "mysql.numeric.v1" }), "sample", ErrInvalidProfileID},
		{"empty true probe", cloneBool(func(e *Expansion) { e.Probes.Boolean.TruePayload = "" }), "sample", ErrInvalidProbe},
		{"empty false probe", cloneBool(func(e *Expansion) { e.Probes.Boolean.FalsePayload = "" }), "sample", ErrInvalidProbe},
		{"duplicate boolean probes", cloneBool(func(e *Expansion) { e.Probes.Boolean.FalsePayload = e.Probes.Boolean.TruePayload }), "sample", ErrDuplicateProbes},
		{"boolean replace equals baseline", cloneBool(func(e *Expansion) { e.Probes.Boolean.TruePayload = "sample" }), "sample", ErrProbeEqualsBaseline},
		{"boolean probe exceeds 512 runes", cloneBool(func(e *Expansion) { e.Probes.Boolean.TruePayload = strings.Repeat("x", 513) }), "sample", ErrInvalidProbe},
		{"boolean probe has control rune", cloneBool(func(e *Expansion) { e.Probes.Boolean.TruePayload = "x\x00y" }), "sample", ErrInvalidProbe},
		{"boolean budget too low", cloneBool(func(e *Expansion) { e.Limits.MaxRequests = 5 }), "sample", ErrInvalidBudget},
		{"boolean budget too high", cloneBool(func(e *Expansion) { e.Limits.MaxRequests = 18 }), "sample", ErrInvalidBudget},
		{"rps below min", cloneBool(func(e *Expansion) { e.Limits.RequestsPerSecond = 0.05 }), "sample", ErrInvalidLimits},
		{"rps above max", cloneBool(func(e *Expansion) { e.Limits.RequestsPerSecond = 10.1 }), "sample", ErrInvalidLimits},
		{"rps NaN", cloneBool(func(e *Expansion) { e.Limits.RequestsPerSecond = math.NaN() }), "sample", ErrInvalidLimits},
		{"timeout below min", cloneBool(func(e *Expansion) { e.Limits.TimeoutSeconds = 0.05 }), "sample", ErrInvalidLimits},
		{"timeout above max", cloneBool(func(e *Expansion) { e.Limits.TimeoutSeconds = 60.1 }), "sample", ErrInvalidLimits},
		{"timeout Inf", cloneBool(func(e *Expansion) { e.Limits.TimeoutSeconds = math.Inf(1) }), "sample", ErrInvalidLimits},
		{"error probe empty", cloneErr(func(e *Expansion) { e.Probes.Error.ErrorPayload = "" }), "sample", ErrInvalidProbe},
		{"error replace equals baseline", cloneErr(func(e *Expansion) { e.Probes.Error.ErrorPayload = "sample" }), "sample", ErrProbeEqualsBaseline},
		{"error probe matches signature", cloneErr(func(e *Expansion) { e.Probes.Error.ErrorPayload = "ORA-00933: SQL command not properly ended" }), "sample", ErrErrorSignatureProbe},
		{"error budget mismatch", cloneErr(func(e *Expansion) { e.Limits.MaxRequests = 6 }), "sample", ErrInvalidBudget},
		{"error signatures empty", cloneErr(func(e *Expansion) { e.ErrorSignatures = nil }), "sample", ErrInvalidSignatures},
		{"error signature wrong dialect", cloneErr(func(e *Expansion) {
			e.ErrorSignatures = []decision.Signature{{DBMS: "sqlite", ID: "sqlite_operational_syntax"}}
		}), "sample", ErrInvalidSignatures},
		{"error signature unknown id", cloneErr(func(e *Expansion) { e.ErrorSignatures = []decision.Signature{{DBMS: "mysql", ID: "unreviewed_sig"}} }), "sample", ErrInvalidSignatures},
		{"error signature duplicate", cloneErr(func(e *Expansion) { e.ErrorSignatures = append(e.ErrorSignatures, e.ErrorSignatures[0]) }), "sample", ErrInvalidSignatures},
		{"time delay empty", cloneTime(func(e *Expansion) { e.Probes.Time.DelayPayload = "" }), "sample", ErrInvalidProbe},
		{"time duplicate probes", cloneTime(func(e *Expansion) { e.Probes.Time.ControlPayload = e.Probes.Time.DelayPayload }), "sample", ErrDuplicateProbes},
		{"time replace equals baseline", cloneTime(func(e *Expansion) { e.Probes.Time.ControlPayload = "sample" }), "sample", ErrProbeEqualsBaseline},
		{"time delay below 0.25", cloneTime(func(e *Expansion) { e.Probes.Time.ExpectedDelaySeconds = 0.24 }), "sample", ErrInvalidLimits},
		{"time delay above 2.0", cloneTime(func(e *Expansion) { e.Probes.Time.ExpectedDelaySeconds = 2.1 }), "sample", ErrInvalidLimits},
		{"time timeout below delay+0.5", cloneTime(func(e *Expansion) { e.Limits.TimeoutSeconds = 0.99 }), "sample", ErrInvalidLimits},
		{"time timeout above 8.0", cloneTime(func(e *Expansion) { e.Limits.TimeoutSeconds = 8.1 }), "sample", ErrInvalidLimits},
		{"time budget mismatch", cloneTime(func(e *Expansion) { e.Limits.MaxRequests = 6 }), "sample", ErrInvalidBudget},
		{"time schedule missing", cloneTime(func(e *Expansion) { e.TimeSchedule = nil }), "sample", ErrInvalidTimeSchedule},
		{"time repetitions mismatch", cloneTime(func(e *Expansion) { e.TimeSchedule.Repetitions = 2 }), "sample", ErrInvalidTimeSchedule},
		{"time deadline too short", cloneTime(func(e *Expansion) { e.TimeSchedule.MinimumDeadlineSeconds = 10.0 }), "sample", ErrInvalidTimeSchedule},
		{"time deadline exceeds 120s", cloneTime(func(e *Expansion) {
			e.Limits.TimeoutSeconds = 8.0
			e.Limits.RequestsPerSecond = 0.1
			e.TimeSchedule.MinimumDeadlineSeconds = TimeMinimumDeadlineSeconds(e.Limits)
		}), "sample", ErrInvalidTimeSchedule},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateExpansion(tc.exp, tc.baseline)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateExpansion err = %v; want %v", err, tc.wantErr)
			}
		})
	}
}

func TestDiagnosticsDoNotLeakSentinelsOrProbes(t *testing.T) {
	const sentinel = "DIAGNOSTIC-SENTINEL-VALUE"
	if _, err := Lookup(sentinel + ".string-quoted.v1"); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("Lookup leaked sentinel or succeeded unexpectedly: %v", err)
	}
	profile, err := Lookup("mysql.string-quoted.v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profile.Expand(CheckBoolean, ModeReplace, sentinel+"\n"); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("Expand leaked baseline sentinel: %v", err)
	}
	exp, err := profile.Expand(CheckError, ModeReplace, "sample")
	if err != nil {
		t.Fatal(err)
	}
	exp.Probes.Error.ErrorPayload = sentinel
	if err := ValidateExpansion(exp, sentinel); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("ValidateExpansion leaked probe or baseline sentinel: %v", err)
	}
}

func TestErrorSignaturesRegistryMatchesDecisionAllowlist(t *testing.T) {
	for _, entry := range reviewedErrorSignatures {
		if !decision.KnownSignature(entry.signature) {
			t.Fatalf("signature %+v is not in decision.KnownSignature", entry.signature)
		}
	}
	for _, id := range SupportedIDs() {
		profile, err := Lookup(id)
		if err != nil {
			t.Fatal(err)
		}
		sigs := profile.ErrorSignatures()
		if len(sigs) == 0 {
			t.Fatalf("%s has no error signatures", id)
		}
		for _, sig := range sigs {
			if !decision.KnownSignature(sig) || sig.DBMS != string(profile.Dialect()) {
				t.Fatalf("%s signature %+v invalid for dialect", id, sig)
			}
		}
		// Mutating returned slice must not affect subsequent calls.
		sigs[0].ID = "mutated"
		if profile.ErrorSignatures()[0].ID == "mutated" {
			t.Fatalf("%s ErrorSignatures returned aliased backing array", id)
		}
	}
}

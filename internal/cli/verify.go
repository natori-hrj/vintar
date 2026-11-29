package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/decision"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/natori-hrj/vintar/internal/localfs"
	"github.com/natori-hrj/vintar/internal/report"
	"github.com/natori-hrj/vintar/internal/strictjson"
)

const (
	verifyMaxRequests = 48
	verifyMaxEvidence = 1 << 20
	verifyNotice      = "Evidence: operator-supplied saved observations; not authenticated measurements.\n"
)

var errVerifyEvidence = errors.New("invalid saved observations")

type verifyEvidence struct {
	Version int              `json:"schema_version"`
	Cases   []verifyCaseData `json:"cases"`
}

type verifyCaseData struct {
	ID      string                 `json:"case_id"`
	Digest  string                 `json:"case_sha256"`
	Boolean *decision.BooleanInput `json:"boolean"`
	Time    *decision.TimeInput    `json:"time"`
	Error   *decision.ErrorInput   `json:"error"`
}

func runVerify(i invocation, args []string) int {
	fs := i.flags()
	casePath := fs.String("cases", "", "Workspace-relative case file or directory (required).")
	observations := fs.String("observations", "", "Workspace-relative saved observation JSON (required).")
	authorized := fs.Bool("authorized", false, "Confirm authorization to evaluate the saved observations.")
	if code, stop := i.parse(fs, args, 0); stop {
		return code
	}
	if *casePath == "" || *observations == "" || !*authorized {
		return diagnostic(i.stderr, badUsage, "--cases, --observations and --authorized are required.")
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, operation, "Cannot open the workspace.")
	}
	defer root.Close()
	cases, err := casefile.LoadBatch(i.ctx, root, *casePath, verifyMaxRequests)
	if err != nil {
		return offlineInputFailure(i.ctx, i.stderr, err, "Cannot load the selected cases.")
	}
	if !verifyPolicy(i.ctx, cases, os.LookupEnv, time.Now()) {
		return offlineFailure(i.ctx, i.stderr, badInput, "Trusted verification policy does not authorize the selected cases.")
	}
	saved, err := localfs.ReadFile(i.ctx, root, *observations, verifyMaxEvidence)
	if err != nil {
		return offlineInputFailure(i.ctx, i.stderr, err, "Cannot read saved observations.")
	}
	data, err := decodeVerifyEvidence(saved.Data)
	if err != nil {
		return offlineFailure(i.ctx, i.stderr, badInput, "Invalid saved observations.")
	}
	generated, exit, err := verifyReport(i.ctx, cases, data)
	if err != nil || i.ctx.Err() != nil {
		return offlineFailure(i.ctx, i.stderr, badInput, "Saved observations do not match the selected cases.")
	}
	// Batch v1 has no provenance field. Keep stdout schema-compatible and
	// accompany every emitted report with the fixed provenance notice.
	if code := writeText(i.stderr, i.stderr, verifyNotice, 0); code != 0 {
		return code
	}
	return writeText(i.stdout, i.stderr, string(generated), exit)
}

func verifyPolicy(ctx context.Context, cases []casefile.Case, lookup func(string) (string, bool), now time.Time) bool {
	if len(cases) == 0 || lookup == nil {
		return false
	}
	rawTarget, _ := lookup("VINTAR_TARGET_ORIGIN")
	target, err := execution.ParseTrustedOrigin(rawTarget)
	if err != nil {
		return false
	}
	var policy *execution.RuntimePolicy
	var remaining int64
	if cases[0].Version == casefile.Version1 {
		rawAllowed, _ := lookup("VINTAR_ALLOWED_ORIGIN")
		allowed, err := execution.ParseTrustedOrigin(rawAllowed)
		if err != nil || target != allowed {
			return false
		}
	} else {
		policy, err = execution.LoadRuntimePolicy(lookup)
		if err != nil {
			return false
		}
		remaining = int64(policy.Limits().MaxRequests)
	}
	for _, c := range cases {
		origin, err := execution.ParseTrustedOrigin(c.Request.AllowedOrigin)
		if ctx.Err() != nil || err != nil || origin != target {
			return false
		}
		if policy == nil {
			continue
		}
		a := c.Approval
		request := execution.ApprovalRequest{
			CaseID: c.ID, IdentityID: *c.IdentityID, Origin: target,
			Method: string(a.Method), Path: a.Path, Environment: a.EnvironmentClass,
		}
		if post := a.PostJSON; post != nil {
			request.OperationDigest = post.OperationDefinitionSHA256
			request.BaselineDigest = post.BaselineBodySHA256
			request.SideEffect = post.SideEffect
		}
		remaining -= c.Limits.MaxRequests
		if remaining < 0 || policy.CheckOfflineApproval(request, now) != nil {
			return false
		}
	}
	return true
}

func decodeVerifyEvidence(data []byte) (verifyEvidence, error) {
	var evidence verifyEvidence
	value, err := strictjson.Parse(data)
	if err != nil || !matchesEvidenceFields(value, reflect.TypeFor[verifyEvidence]()) {
		return evidence, errVerifyEvidence
	}
	// strictjson has already checked duplicate keys, UTF-8, depth and
	// numbers. Decode the original bytes to preserve numeric token types.
	if err := json.Unmarshal(data, &evidence); err != nil || evidence.Version != 1 {
		return verifyEvidence{}, errVerifyEvidence
	}
	return evidence, nil
}

// The existing decision types define the per-check wire fields. Check exact
// field spelling before encoding/json can fold names or coerce null to zero.
func matchesEvidenceFields(value any, typ reflect.Type) bool {
	switch typ.Kind() {
	case reflect.Pointer:
		return value == nil || matchesEvidenceFields(value, typ.Elem())
	case reflect.Slice:
		if value == nil {
			return true
		}
		items, ok := value.([]any)
		if !ok {
			return false
		}
		for _, item := range items {
			if !matchesEvidenceFields(item, typ.Elem()) {
				return false
			}
		}
		return true
	case reflect.Struct:
		fields, ok := value.(map[string]any)
		if !ok || !hasRequiredEvidence(typ, fields) {
			return false
		}
		for key, item := range fields {
			if !matchesEvidenceField(typ, key, item) {
				return false
			}
		}
		return true
	case reflect.String:
		_, ok := value.(string)
		return ok
	case reflect.Bool:
		_, ok := value.(bool)
		return ok
	case reflect.Int, reflect.Int64:
		_, ok := value.(json.Number)
		return ok
	case reflect.Float64:
		switch value.(type) {
		case json.Number, float64:
			return true
		}
	}
	return false
}

// A missing measurement must not become an explicit negative or zero when
// unmarshaled. Optional sections still follow the existing decision types.
func hasRequiredEvidence(typ reflect.Type, fields map[string]any) bool {
	switch typ {
	case reflect.TypeFor[decision.BooleanInput](), reflect.TypeFor[decision.TimeInput]():
		_, ok := fields["RequestCount"]
		return ok
	case reflect.TypeFor[decision.Observation](), reflect.TypeFor[decision.TimingPredicates](),
		reflect.TypeFor[decision.Confirmation]():
		// The exact-name check rejects unknown fields, so every field must
		// be supplied (nullable fields may still be explicitly null).
		return len(fields) == typ.NumField()
	case reflect.TypeFor[decision.ErrorObservation]():
		if failure, _ := fields["Failure"].(string); failure != "" {
			return true // A terminal failure has no response to assess.
		}
		_, status := fields["StatusCode"]
		_, truncated := fields["Truncated"]
		_, matches := fields["Matches"].([]any)
		return status && truncated && matches
	default:
		return true
	}
}

func matchesEvidenceField(typ reflect.Type, key string, value any) bool {
	for index := range typ.NumField() {
		field := typ.Field(index)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" {
			name = field.Name
		}
		if name != "-" && key == name {
			return matchesEvidenceFields(value, field.Type)
		}
	}
	return false
}

func verifyReport(ctx context.Context, cases []casefile.Case, saved verifyEvidence) ([]byte, int, error) {
	if len(cases) == 0 || len(saved.Cases) != len(cases) {
		return nil, 2, errVerifyEvidence
	}
	byID := make(map[string]verifyCaseData, len(saved.Cases))
	for _, item := range saved.Cases {
		if _, exists := byID[item.ID]; exists {
			return nil, 2, errVerifyEvidence
		}
		byID[item.ID] = item
	}
	planned := make([]string, 0, len(cases))
	records := make([]report.Record, 0, len(cases))
	for _, c := range cases {
		if err := ctx.Err(); err != nil {
			return nil, 130, err
		}
		item, ok := byID[c.ID]
		if !ok || item.Digest != hex.EncodeToString(c.SourceSHA256[:]) {
			return nil, 2, errVerifyEvidence
		}
		result, err := item.decide(c)
		if err != nil || result.RequestCount > c.Limits.MaxRequests {
			return nil, 2, errVerifyEvidence
		}
		planned = append(planned, c.ID)
		records = append(records, report.Record{CaseID: c.ID, Expected: decision.Verdict(c.ExpectedVerdict), Decision: result})
	}
	return report.MarshalBatch(planned, records, false)
}

func (item verifyCaseData) decide(c casefile.Case) (decision.Result, error) {
	switch {
	case c.Check == casefile.CheckBoolean && item.Boolean != nil && item.Time == nil && item.Error == nil:
		recorded := item.Boolean.Confirmation
		configured := c.Probes.Boolean.Confirmation != nil
		if configured != (recorded != nil && recorded.Configured) {
			return decision.Result{}, errVerifyEvidence
		}
		return decision.EvaluateBoolean(*item.Boolean)
	case c.Check == casefile.CheckTime && item.Boolean == nil && item.Time != nil && item.Error == nil:
		return decision.EvaluateTime(*item.Time)
	case c.Check == casefile.CheckError && item.Boolean == nil && item.Time == nil && item.Error != nil:
		return decision.EvaluateError(*item.Error)
	default:
		return decision.Result{}, errVerifyEvidence
	}
}

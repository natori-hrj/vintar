package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/httpurl"
	"github.com/natori-hrj/vintar/internal/sqliprofile"
	"github.com/natori-hrj/vintar/internal/strictjson"
	"github.com/pelletier/go-toml/v2"
)

const (
	generationContractVersion = 1
	generationReportType      = "get_query_case_generation"
	generationManifestName    = "manifest-v1.json"
	schemaV2MaxCaseBytes      = 65_536
	schemaV2MaxParams         = 128
	schemaV2MaxParamName      = 256
	schemaV2MaxParamValue     = 2048
	schemaV2MaxURL            = 2048
)

var (
	v2IdentityPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	v2EnvironmentPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

// GeneratedCase is one deterministic, inert Case Schema v2 TOML artifact.
// It carries no execution authority.
type GeneratedCase struct {
	ID         string
	Type       sqliprofile.Check
	UnitSHA256 string
	File       string
	SHA256     string
	Content    []byte
	Expansion  sqliprofile.Expansion
}

// GeneratedCaseSet is the complete offline output of GET/query Case Schema v2
// generation, consisting of one manifest and one or more case files.
type GeneratedCaseSet struct {
	ManifestFile string
	Manifest     []byte
	Cases        []GeneratedCase
	ReviewSHA256 string
	InputID      string
	CandidateID  string
	ProfileID    string
}

type generationManifest struct {
	SchemaVersion    int                        `json:"schema_version"`
	ReportType       string                     `json:"report_type"`
	GeneratorVersion int                        `json:"generator_version"`
	Review           generationManifestReview   `json:"review"`
	Cases            []generationManifestRecord `json:"cases"`
}

type generationManifestReview struct {
	SchemaVersion     int    `json:"schema_version"`
	ReportType        string `json:"report_type"`
	GeneratorVersion  int    `json:"generator_version"`
	SpecSHA256        string `json:"spec_sha256"`
	DraftBundleSHA256 string `json:"draft_bundle_sha256"`
	ReviewSHA256      string `json:"review_sha256"`
	InputID           string `json:"input_id"`
}

type generationManifestRecord struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	UnitSHA256 string `json:"unit_sha256"`
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
}

type v2GenerationConfig struct {
	inputID          string
	identityID       string
	environmentClass string
	profile          sqliprofile.Profile
	checks           []sqliprofile.Check
	targetURL        string
	targetPath       string
	allowedOrigin    string
	mode             sqliprofile.InjectionMode
}

// GenerateGetQueryCases revalidates the complete offline OpenAPI -> draft ->
// answers -> review provenance chain and deterministically materializes Case
// Schema v2 GET/query cases and manifest-v1.json. It performs no file,
// environment, or network I/O and grants no execution authority.
func (d *Document) GenerateGetQueryCases(ctx context.Context, draft, answers, review, config []byte) (GeneratedCaseSet, error) {
	if err := ctx.Err(); err != nil {
		return GeneratedCaseSet{}, err
	}
	cfg, err := parseV2GenerationConfig(config)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	parsedReview, err := strictjson.Parse(review)
	reviewObject, ok := parsedReview.(map[string]any)
	if err != nil || !ok {
		return GeneratedCaseSet{}, errors.New("Cannot read review report. Supply the bounded JSON output from review-draft.")
	}
	if reviewObject["schema_version"] != json.Number(strconv.Itoa(draftReviewSchemaVersion)) ||
		reviewObject["report_type"] != "discovery_draft_review" ||
		reviewObject["generator_version"] != json.Number(strconv.Itoa(GeneratorVersion)) {
		return GeneratedCaseSet{}, fmt.Errorf("Invalid review report version or type. Supply the current version %d JSON output from review-draft.", draftReviewSchemaVersion)
	}
	reviewInputID, ok := reviewObject["input_id"].(string)
	if !ok || reviewInputID == "" {
		return GeneratedCaseSet{}, errors.New("Invalid review report. Supply the current JSON output from review-draft.")
	}
	if cfg.inputID != reviewInputID {
		return GeneratedCaseSet{}, errors.New("Config input ID does not match the reviewed draft. Copy input_id from the current review report.")
	}
	regenerated, err := d.ReviewDraft(ctx, draft, reviewInputID, answers)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	suppliedCanonical, suppliedErr := strictjson.Canonicalize(review)
	regeneratedCanonical, regeneratedErr := strictjson.Canonicalize(regenerated)
	if suppliedErr != nil || regeneratedErr != nil || !bytes.Equal(suppliedCanonical, regeneratedCanonical) {
		return GeneratedCaseSet{}, errors.New("The review report no longer matches the current spec, draft, or answers. Rerun review-draft and supply its current review output.")
	}

	verdict, ok := reviewObject["expected_verdict"].(string)
	if !ok || (verdict != "not_detected" && verdict != "inconclusive" && verdict != "vulnerable") {
		return GeneratedCaseSet{}, errors.New("Review expected verdict is invalid. Rerun review-draft with an explicit expected verdict.")
	}

	operation, selected, err := d.validateBundle(ctx, draft, reviewInputID)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	if operation.Method != "GET" || selected.Location != "query" {
		return GeneratedCaseSet{}, errors.New("Only reviewed GET query parameters are supported by GET/query Case Schema v2 generation.")
	}
	if strings.ContainsAny(operation.Path, "{}") || cfg.targetPath != operation.Path {
		return GeneratedCaseSet{}, errors.New("Target URL path must match the reviewed literal GET OpenAPI path.")
	}

	params, occurrence, baseline, err := d.collectReviewedQueryParams(ctx, operation, answers, reviewInputID, selected.Name)
	if err != nil {
		return GeneratedCaseSet{}, err
	}

	expansions := make([]sqliprofile.Expansion, 0, len(cfg.checks))
	for _, check := range cfg.checks {
		exp, err := cfg.profile.Expand(check, cfg.mode, baseline)
		if err != nil {
			return GeneratedCaseSet{}, err
		}
		expansions = append(expansions, exp)
	}

	reviewMeta := generationManifestReview{
		SchemaVersion:     draftReviewSchemaVersion,
		ReportType:        "discovery_draft_review",
		GeneratorVersion:  GeneratorVersion,
		SpecSHA256:        d.digest,
		DraftBundleSHA256: digestBytes(draft),
		ReviewSHA256:      digestBytes(regenerated),
		InputID:           reviewInputID,
	}
	return renderV2CaseSet(renderV2Input{
		identityID:       cfg.identityID,
		expectedVerdict:  verdict,
		targetURL:        cfg.targetURL,
		allowedOrigin:    cfg.allowedOrigin,
		params:           params,
		selectedName:     selected.Name,
		occurrence:       occurrence,
		mode:             cfg.mode,
		path:             operation.Path,
		environmentClass: cfg.environmentClass,
		profileID:        cfg.profile.ID(),
		reviewMeta:       reviewMeta,
		expansions:       expansions,
	})
}

func (d *Document) collectReviewedQueryParams(ctx context.Context, operation *InventoryOperation, answers []byte, inputID, selectedName string) ([]materialParameter, int64, string, error) {
	answerValue, err := strictjson.Parse(answers)
	if err != nil {
		return nil, 0, "", errors.New("Cannot read review answers. Supply a bounded UTF-8 JSON file with unique keys.")
	}
	answerObject, _ := answerValue.(map[string]any)
	decisions, _ := answerObject["parameters"].(map[string]any)
	resolver := draftReviewCandidates{
		ctx:     ctx,
		root:    d.root,
		targets: make(map[string]referenceTarget),
		digests: make(map[string]string),
	}
	params := make([]materialParameter, 0, len(operation.Inputs))
	var occurrence int64
	var baseline string
	selectedFound := false
	selectedOmitted := false
	for _, input := range operation.Inputs {
		if err := ctx.Err(); err != nil {
			return nil, 0, "", err
		}
		if input.Location != "query" {
			continue
		}
		decision, value, err := resolver.decision(input, decisions[input.Name])
		if err != nil {
			return nil, 0, "", err
		}
		if decision.Status == "omitted" {
			selectedOmitted = selectedOmitted || input.ID == inputID
			continue
		}
		encoded, err := queryMaterialValue(value)
		if err != nil {
			return nil, 0, "", err
		}
		nameRunes := utf8.RuneCountInString(input.Name)
		valueRunes := utf8.RuneCountInString(encoded)
		if nameRunes < 1 || nameRunes > schemaV2MaxParamName || valueRunes > schemaV2MaxParamValue {
			return nil, 0, "", errors.New("Reviewed query parameter exceeds Case Schema v2 length bounds.")
		}
		if input.Name == selectedName {
			if input.ID == inputID {
				selectedFound = true
				baseline = encoded
			} else if !selectedFound {
				occurrence++
			}
		}
		params = append(params, materialParameter{name: input.Name, value: encoded})
	}
	if selectedOmitted || !selectedFound {
		return nil, 0, "", errors.New("The reviewed injection parameter was omitted or absent. Supply a concrete value in answers and rerun review-draft.")
	}
	if len(params) < 1 || len(params) > schemaV2MaxParams {
		return nil, 0, "", errors.New("Reviewed query parameter count exceeds Case Schema v2 bounds.")
	}
	return params, occurrence, baseline, nil
}

func parseV2GenerationConfig(data []byte) (v2GenerationConfig, error) {
	if len(data) > schemaV2MaxCaseBytes || !utf8.Valid(data) {
		return v2GenerationConfig{}, errors.New("Cannot read generation config. Supply bounded UTF-8 TOML with config_version = 1.")
	}
	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return v2GenerationConfig{}, errors.New("Cannot read generation config. Supply bounded UTF-8 TOML with config_version = 1.")
	}
	if !exactKeys(raw, "config_version", "input_id", "identity_id", "environment_class", "profile", "checks", "target", "injection", "review") {
		return v2GenerationConfig{}, errors.New("Invalid generation config keys. Supply only the closed version 1 configuration fields.")
	}
	if raw["config_version"] != int64(generationContractVersion) {
		return v2GenerationConfig{}, errors.New("Unsupported generation config version. Set config_version = 1.")
	}
	inputID, ok := nonemptyString(raw["input_id"])
	if !ok {
		return v2GenerationConfig{}, errors.New("Invalid generation config input_id. Supply the reviewed input identifier.")
	}
	identityID, ok := nonemptyString(raw["identity_id"])
	if !ok || !validV2Text(identityID) || !v2IdentityPattern.MatchString(identityID) {
		return v2GenerationConfig{}, errors.New("Invalid generation config identity_id. Use a symbolic Case Schema v2 identity identifier.")
	}
	environmentClass, ok := nonemptyString(raw["environment_class"])
	if !ok || !validV2Text(environmentClass) || !v2EnvironmentPattern.MatchString(environmentClass) {
		return v2GenerationConfig{}, errors.New("Invalid generation config environment_class. Use a Case Schema v2 environment class.")
	}
	profileID, ok := nonemptyString(raw["profile"])
	if !ok {
		return v2GenerationConfig{}, errors.New("Invalid generation config profile. Supply an explicit versioned probe profile identifier.")
	}
	profile, err := sqliprofile.Lookup(profileID)
	if err != nil {
		return v2GenerationConfig{}, err
	}

	checks, err := parseV2Checks(raw["checks"], profile)
	if err != nil {
		return v2GenerationConfig{}, err
	}

	targetTable, ok := exactTable(raw["target"], "url", "allowed_origin")
	if !ok {
		return v2GenerationConfig{}, errors.New("Invalid target config. Supply only url and allowed_origin.")
	}
	targetURL, urlOK := nonemptyString(targetTable["url"])
	allowedOrigin, originOK := nonemptyString(targetTable["allowed_origin"])
	if !urlOK || !originOK || utf8.RuneCountInString(targetURL) > schemaV2MaxURL || utf8.RuneCountInString(allowedOrigin) > schemaV2MaxURL {
		return v2GenerationConfig{}, errors.New("Invalid target config. Supply bounded url and allowed_origin strings.")
	}
	parsedURL, parsedOrigin, err := httpurl.Parse(targetURL)
	if err != nil || parsedURL.ForceQuery || parsedURL.RawQuery != "" || parsedURL.EscapedPath() == "" {
		return v2GenerationConfig{}, errors.New("Invalid target URL. Supply an absolute HTTP(S) URL with a literal path and no userinfo, query, or fragment.")
	}
	configuredOrigin, err := httpurl.ParseOrigin(allowedOrigin)
	if err != nil || parsedOrigin != configuredOrigin {
		return v2GenerationConfig{}, errors.New("Target URL does not match configured allowed_origin.")
	}

	injectionTable, ok := exactTable(raw["injection"], "mode")
	if !ok {
		return v2GenerationConfig{}, errors.New("Invalid injection config. Supply only mode.")
	}
	modeRaw, modeOK := injectionTable["mode"].(string)
	mode := sqliprofile.InjectionMode(modeRaw)
	if !modeOK || (mode != sqliprofile.ModeAppend && mode != sqliprofile.ModeReplace) {
		return v2GenerationConfig{}, errors.New("Invalid injection mode. Set injection.mode to append or replace.")
	}

	reviewTable, ok := exactTable(raw["review"], "side_effect", "side_effect_confirmed", "synthetic_non_secret_values_confirmed")
	if !ok {
		return v2GenerationConfig{}, errors.New("Invalid review attestation config. Supply side_effect, side_effect_confirmed, and synthetic_non_secret_values_confirmed.")
	}
	sideEffect, seOK := reviewTable["side_effect"].(string)
	seConfirmed, seConfOK := reviewTable["side_effect_confirmed"].(bool)
	nonSecretConfirmed, nsConfOK := reviewTable["synthetic_non_secret_values_confirmed"].(bool)
	if !seOK || sideEffect != "no_side_effect" || !seConfOK || !seConfirmed || !nsConfOK || !nonSecretConfirmed {
		return v2GenerationConfig{}, errors.New("Generation requires explicit review attestations: side_effect = \"no_side_effect\", side_effect_confirmed = true, and synthetic_non_secret_values_confirmed = true.")
	}

	return v2GenerationConfig{
		inputID:          inputID,
		identityID:       identityID,
		environmentClass: environmentClass,
		profile:          profile,
		checks:           checks,
		targetURL:        targetURL,
		targetPath:       parsedURL.EscapedPath(),
		allowedOrigin:    allowedOrigin,
		mode:             mode,
	}, nil
}

func parseV2Checks(raw any, profile sqliprofile.Profile) ([]sqliprofile.Check, error) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, errors.New("Invalid generation checks. Supply one or more supported SQLi check types.")
	}
	seen := make(map[sqliprofile.Check]bool, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, errors.New("Invalid generation check entry. Supply supported SQLi check type strings.")
		}
		check := sqliprofile.Check(text)
		switch check {
		case sqliprofile.CheckBoolean, sqliprofile.CheckError, sqliprofile.CheckTime:
		default:
			return nil, errors.New("Unsupported check type in generation config.")
		}
		if seen[check] {
			return nil, errors.New("Duplicate check types are not allowed in generation config.")
		}
		if !profile.SupportsCheck(check) {
			return nil, sqliprofile.ErrUnsupportedCheck
		}
		seen[check] = true
	}
	order := []sqliprofile.Check{sqliprofile.CheckBoolean, sqliprofile.CheckError, sqliprofile.CheckTime}
	checks := make([]sqliprofile.Check, 0, len(seen))
	for _, check := range order {
		if seen[check] {
			checks = append(checks, check)
		}
	}
	return checks, nil
}

type renderV2Input struct {
	identityID       string
	expectedVerdict  string
	targetURL        string
	allowedOrigin    string
	params           []materialParameter
	selectedName     string
	occurrence       int64
	mode             sqliprofile.InjectionMode
	path             string
	environmentClass string
	profileID        string
	reviewMeta       generationManifestReview
	expansions       []sqliprofile.Expansion
}

func renderV2CaseSet(in renderV2Input) (GeneratedCaseSet, error) {
	cases := make([]GeneratedCase, 0, len(in.expansions))
	manifestCases := make([]generationManifestRecord, 0, len(in.expansions))

	for _, exp := range in.expansions {
		unitSHA256, err := hashV2Unit(in, exp)
		if err != nil {
			return GeneratedCaseSet{}, err
		}
		caseID := "case-" + unitSHA256[:32]
		fileName := caseID + ".toml"
		content, err := renderV2CaseTOML(in, exp, caseID)
		if err != nil {
			return GeneratedCaseSet{}, err
		}
		fileSHA256 := digestBytes(content)
		cases = append(cases, GeneratedCase{
			ID:         caseID,
			Type:       exp.Check,
			UnitSHA256: unitSHA256,
			File:       fileName,
			SHA256:     fileSHA256,
			Content:    content,
			Expansion:  exp,
		})
		manifestCases = append(manifestCases, generationManifestRecord{
			ID:         caseID,
			Type:       string(exp.Check),
			UnitSHA256: unitSHA256,
			File:       fileName,
			SHA256:     fileSHA256,
		})
	}

	manifest := generationManifest{
		SchemaVersion:    generationContractVersion,
		ReportType:       generationReportType,
		GeneratorVersion: GeneratorVersion,
		Review:           in.reviewMeta,
		Cases:            manifestCases,
	}
	manifestBytes, err := MarshalArtifact(manifest)
	if err != nil {
		return GeneratedCaseSet{}, err
	}

	return GeneratedCaseSet{
		ManifestFile: generationManifestName,
		Manifest:     manifestBytes,
		Cases:        cases,
		ReviewSHA256: in.reviewMeta.ReviewSHA256,
		InputID:      in.reviewMeta.InputID,
		ProfileID:    in.profileID,
	}, nil
}

func hashV2Unit(in renderV2Input, exp sqliprofile.Expansion) (string, error) {
	paramPairs := make([]any, 0, len(in.params))
	for _, p := range in.params {
		paramPairs = append(paramPairs, []any{p.name, p.value})
	}
	var probesObj map[string]any
	switch exp.Check {
	case sqliprofile.CheckBoolean:
		probesObj = map[string]any{
			"true_payload":  exp.Probes.Boolean.TruePayload,
			"false_payload": exp.Probes.Boolean.FalsePayload,
		}
	case sqliprofile.CheckError:
		probesObj = map[string]any{
			"error_payload": exp.Probes.Error.ErrorPayload,
		}
	case sqliprofile.CheckTime:
		probesObj = map[string]any{
			"delay_payload":          exp.Probes.Time.DelayPayload,
			"control_payload":        exp.Probes.Time.ControlPayload,
			"expected_delay_seconds": exp.Probes.Time.ExpectedDelaySeconds,
		}
	default:
		return "", sqliprofile.ErrUnsupportedCheck
	}

	// json.Number encodes as JSON integer; float64 encodes as JSON float with
	// explicit decimal point for integral values (e.g. 2.0, 5.0, 1.0).
	unit := map[string]any{
		"version":          json.Number("2"),
		"identity_id":      in.identityID,
		"type":             string(exp.Check),
		"expected_verdict": in.expectedVerdict,
		"request": map[string]any{
			"method":         "GET",
			"url":            in.targetURL,
			"allowed_origin": in.allowedOrigin,
			"params":         paramPairs,
		},
		"injection": map[string]any{
			"location":   "query",
			"name":       in.selectedName,
			"occurrence": json.Number(strconv.FormatInt(in.occurrence, 10)),
			"mode":       string(in.mode),
		},
		"probes": probesObj,
		"limits": map[string]any{
			"max_requests":        json.Number(strconv.FormatInt(exp.Limits.MaxRequests, 10)),
			"requests_per_second": exp.Limits.RequestsPerSecond,
			"timeout_seconds":     exp.Limits.TimeoutSeconds,
		},
		"approval": map[string]any{
			"method":            "GET",
			"path":              in.path,
			"environment_class": in.environmentClass,
		},
	}

	var buf bytes.Buffer
	if err := strictjson.NewEncoder(&buf, nil).Value(unit); err != nil {
		return "", errors.New("Cannot canonicalize generation unit.")
	}
	return digestBytes(buf.Bytes()), nil
}

func renderV2CaseTOML(in renderV2Input, exp sqliprofile.Expansion, caseID string) ([]byte, error) {
	var out boundedCaseBuilder
	out.WriteString("version = 2\nidentity_id = ")
	out.WriteTOMLString(in.identityID)
	out.WriteString("\nid = ")
	out.WriteTOMLString(caseID)
	out.WriteString("\ntype = ")
	out.WriteTOMLString(string(exp.Check))
	out.WriteString("\nexpected_verdict = ")
	out.WriteTOMLString(in.expectedVerdict)

	out.WriteString("\n\n[request]\nmethod = \"GET\"\nurl = ")
	out.WriteTOMLString(in.targetURL)
	out.WriteString("\nallowed_origin = ")
	out.WriteTOMLString(in.allowedOrigin)
	out.WriteString("\nparams = [")
	for i, param := range in.params {
		if i != 0 {
			out.WriteString(", ")
		}
		out.appendByte('[')
		out.WriteTOMLString(param.name)
		out.WriteString(", ")
		out.WriteTOMLString(param.value)
		out.appendByte(']')
	}
	out.WriteString("]\n")

	out.WriteString("\n[injection]\nlocation = \"query\"\nname = ")
	out.WriteTOMLString(in.selectedName)
	fmt.Fprintf(&out, "\noccurrence = %d\nmode = ", in.occurrence)
	out.WriteTOMLString(string(in.mode))

	out.WriteString("\n\n[probes]\n")
	switch exp.Check {
	case sqliprofile.CheckBoolean:
		out.WriteString("true_payload = ")
		out.WriteTOMLString(exp.Probes.Boolean.TruePayload)
		out.WriteString("\nfalse_payload = ")
		out.WriteTOMLString(exp.Probes.Boolean.FalsePayload)
	case sqliprofile.CheckError:
		out.WriteString("error_payload = ")
		out.WriteTOMLString(exp.Probes.Error.ErrorPayload)
	case sqliprofile.CheckTime:
		out.WriteString("delay_payload = ")
		out.WriteTOMLString(exp.Probes.Time.DelayPayload)
		out.WriteString("\ncontrol_payload = ")
		out.WriteTOMLString(exp.Probes.Time.ControlPayload)
		out.WriteString("\nexpected_delay_seconds = ")
		out.WriteString(formatV2Float(exp.Probes.Time.ExpectedDelaySeconds))
	default:
		return nil, sqliprofile.ErrUnsupportedCheck
	}

	fmt.Fprintf(&out, "\n\n[limits]\nmax_requests = %d\nrequests_per_second = %s\ntimeout_seconds = %s\n",
		exp.Limits.MaxRequests,
		formatV2Float(exp.Limits.RequestsPerSecond),
		formatV2Float(exp.Limits.TimeoutSeconds))

	out.WriteString("\n[approval]\nmethod = \"GET\"\npath = ")
	out.WriteTOMLString(in.path)
	out.WriteString("\nenvironment_class = ")
	out.WriteTOMLString(in.environmentClass)
	out.appendByte('\n')

	if out.overflow || len(out.String()) > schemaV2MaxCaseBytes {
		return nil, errors.New("Generated case exceeds the Case Schema v2 size limit.")
	}
	return []byte(out.String()), nil
}

func formatV2Float(value float64) string {
	literal := strconv.FormatFloat(value, 'f', -1, 64)
	if !strings.Contains(literal, ".") {
		literal += ".0"
	}
	return literal
}

func validV2Text(value string) bool {
	for _, r := range value {
		if !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z) {
			return false
		}
	}
	return true
}

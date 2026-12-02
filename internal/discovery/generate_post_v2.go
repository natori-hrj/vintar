package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/httpurl"
	"github.com/natori-hrj/vintar/internal/sqliprofile"
	"github.com/natori-hrj/vintar/internal/strictjson"
	"github.com/pelletier/go-toml/v2"
)

const (
	postGenerationReportType    = "post_json_case_generation"
	postReviewSchemaVersion     = 2
	postReviewReportType        = "post_json_discovery_review"
	postAllowedEnvironmentClass = "isolated_test"
)

var postCandidateIDPattern = regexp.MustCompile(`^post-json-candidate-[0-9a-f]{32}$`)

type postGenerationManifest struct {
	SchemaVersion    int                          `json:"schema_version"`
	ReportType       string                       `json:"report_type"`
	GeneratorVersion int                          `json:"generator_version"`
	Review           postGenerationManifestReview `json:"review"`
	Cases            []generationManifestRecord   `json:"cases"`
}

type postGenerationManifestReview struct {
	SchemaVersion             int    `json:"schema_version"`
	ReportType                string `json:"report_type"`
	SpecSHA256                string `json:"spec_sha256"`
	InventorySHA256           string `json:"inventory_sha256"`
	ReviewSHA256              string `json:"review_sha256"`
	CandidateID               string `json:"candidate_id"`
	OperationDefinitionSHA256 string `json:"operation_definition_sha256"`
	BaselineBodySHA256        string `json:"baseline_body_sha256"`
	ConcreteJSONPointer       string `json:"concrete_json_pointer"`
}

type postV2GenerationConfig struct {
	candidateID      string
	identityID       string
	environmentClass string
	expectedVerdict  string
	profile          sqliprofile.Profile
	checks           []sqliprofile.Check
	targetURL        string
	targetPath       string
	allowedOrigin    string
}

type renderPostV2Input struct {
	identityID                string
	expectedVerdict           string
	targetURL                 string
	allowedOrigin             string
	jsonBody                  string
	concretePointer           string
	candidateID               string
	path                      string
	operationPointer          string
	requestBodyPointer        string
	operationDefinitionSHA256 string
	baselineBodySHA256        string
	environmentClass          string
	profileID                 string
	reviewMeta                postGenerationManifestReview
	expansions                []sqliprofile.Expansion
}

// GeneratePostJSONCases revalidates the complete offline OpenAPI -> POST JSON
// inventory v2 -> answers -> POST JSON review v2 provenance chain and
// deterministically materializes Case Schema v2 POST JSON cases and
// manifest-v1.json. It performs no file, environment, or network I/O and grants
// no execution authority.
func GeneratePostJSONCases(ctx context.Context, spec []byte, source string, inventory, answers, review, config []byte) (GeneratedCaseSet, error) {
	if err := ctx.Err(); err != nil {
		return GeneratedCaseSet{}, err
	}
	cfg, err := parsePostV2GenerationConfig(config)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	if len(review) > postReviewLimit {
		return GeneratedCaseSet{}, errors.New("Cannot read POST JSON review report. Supply the bounded version 2 JSON output from review-post-json.")
	}
	parsedReview, err := strictjson.Parse(review)
	reviewObj, ok := parsedReview.(map[string]any)
	if err != nil || !ok {
		return GeneratedCaseSet{}, errors.New("Cannot read POST JSON review report. Supply the bounded version 2 JSON output from review-post-json.")
	}
	if reviewObj["schema_version"] != json.Number(strconv.Itoa(postReviewSchemaVersion)) ||
		reviewObj["report_type"] != postReviewReportType {
		return GeneratedCaseSet{}, errors.New("Unsupported POST JSON review report version or type. Supply the version 2 JSON output from review-post-json.")
	}
	if reviewObj["candidate_id"] != cfg.candidateID {
		return GeneratedCaseSet{}, errors.New("Config candidate_id does not match the reviewed POST JSON candidate.")
	}
	if reviewObj["identity_id"] != cfg.identityID {
		return GeneratedCaseSet{}, errors.New("Config identity_id does not match the reviewed POST JSON identity.")
	}
	envObj, _ := reviewObj["environment"].(map[string]any)
	if envObj["class"] != postAllowedEnvironmentClass || envObj["confirmed"] != true {
		return GeneratedCaseSet{}, errors.New("POST JSON generation is restricted to confirmed isolated_test reviews.")
	}
	sideEffectObj, _ := reviewObj["side_effect"].(map[string]any)
	if sideEffectObj["class"] != "no_side_effect" || sideEffectObj["confirmed"] != true {
		return GeneratedCaseSet{}, errors.New("POST JSON generation is restricted to confirmed no_side_effect operations.")
	}

	// Recompute the review from spec, inventory, and answers to prove that
	// every digest, pointer, and confirmation still holds for the current spec.
	recomputedReview, recomputedID, err := buildPostJSONReview(ctx, spec, source, source, inventory, answers)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	if recomputedID != cfg.candidateID {
		return GeneratedCaseSet{}, errors.New("Recomputed POST JSON review candidate does not match config candidate_id.")
	}
	equal, err := canonicalJSONEqual(review, recomputedReview)
	if err != nil || !equal {
		return GeneratedCaseSet{}, errors.New("POST JSON review report does not match the current spec, inventory, and answers. Re-run review-post-json.")
	}

	// Extract the canonical baseline JSON body and concrete leaf string.
	postInv, postDoc, err := analyzePostSpec(ctx, spec, source)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	operation, field, candidate, err := matchPostReviewCandidate(postInv, cfg.candidateID)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	if err := verifyPostInventoryAuthFresh(inventory, candidate.ID, operation.Auth); err != nil {
		return GeneratedCaseSet{}, err
	}
	if cfg.targetPath != operation.Path {
		return GeneratedCaseSet{}, errors.New("Target URL path does not match the reviewed POST JSON operation path.")
	}

	answerValue, err := strictjson.Parse(answers)
	if err != nil {
		return GeneratedCaseSet{}, errPostReviewJSON
	}
	answerMap, _ := answerValue.(map[string]any)
	concretePointer, _ := answerMap["concrete_pointer"].(string)

	baselineMeta, bodyValue, err := postDoc.reviewBaseline(operation.Body, source, answerMap["baseline"], answers)
	if err != nil {
		return GeneratedCaseSet{}, err
	}
	if err := validatePostReviewLeaf(field, concretePointer, bodyValue); err != nil {
		return GeneratedCaseSet{}, err
	}
	if containsSurrogate(bodyValue) {
		return GeneratedCaseSet{}, errors.New("Baseline JSON body contains a lone UTF-16 surrogate, which is not valid UTF-8 TOML.")
	}

	var bodyBuf bytes.Buffer
	if err := strictjson.NewEncoder(&bodyBuf, nil).Value(bodyValue); err != nil {
		return GeneratedCaseSet{}, errors.New("Cannot canonicalize reviewed baseline JSON body.")
	}
	jsonBodyBytes := bodyBuf.Bytes()
	if len(jsonBodyBytes) == 0 || len(jsonBodyBytes) > schemaV2MaxCaseBytes || !utf8.Valid(jsonBodyBytes) {
		return GeneratedCaseSet{}, errors.New("Canonical baseline JSON body exceeds the Case Schema v2 size limit.")
	}
	baselineBodySHA256, _ := baselineMeta["body_sha256"].(string)
	if digestBytes(jsonBodyBytes) != baselineBodySHA256 {
		return GeneratedCaseSet{}, errPostBaselineDigest
	}

	baselineLeaf, ok := extractPostStringLeaf(bodyValue, concretePointer)
	if !ok {
		return GeneratedCaseSet{}, errors.New("Reviewed concrete JSON Pointer does not select a valid UTF-8 string leaf.")
	}

	expansions := make([]sqliprofile.Expansion, 0, len(cfg.checks))
	for _, check := range cfg.checks {
		exp, err := cfg.profile.Expand(check, sqliprofile.ModeReplace, baselineLeaf)
		if err != nil {
			return GeneratedCaseSet{}, err
		}
		expansions = append(expansions, exp)
	}

	return renderPostV2CaseSet(renderPostV2Input{
		identityID:                cfg.identityID,
		expectedVerdict:           cfg.expectedVerdict,
		targetURL:                 cfg.targetURL,
		allowedOrigin:             cfg.allowedOrigin,
		jsonBody:                  string(jsonBodyBytes),
		concretePointer:           concretePointer,
		candidateID:               cfg.candidateID,
		path:                      operation.Path,
		operationPointer:          operation.Operation,
		requestBodyPointer:        operation.Body,
		operationDefinitionSHA256: candidate.Digest,
		baselineBodySHA256:        baselineBodySHA256,
		environmentClass:          cfg.environmentClass,
		profileID:                 cfg.profile.ID(),
		reviewMeta: postGenerationManifestReview{
			SchemaVersion:             postReviewSchemaVersion,
			ReportType:                postReviewReportType,
			SpecSHA256:                digestBytes(spec),
			InventorySHA256:           digestBytes(inventory),
			ReviewSHA256:              digestBytes(recomputedReview),
			CandidateID:               cfg.candidateID,
			OperationDefinitionSHA256: candidate.Digest,
			BaselineBodySHA256:        baselineBodySHA256,
			ConcreteJSONPointer:       concretePointer,
		},
		expansions: expansions,
	})
}

func parsePostV2GenerationConfig(data []byte) (postV2GenerationConfig, error) {
	if len(data) > schemaV2MaxCaseBytes || !utf8.Valid(data) {
		return postV2GenerationConfig{}, errors.New("Cannot read generation config. Supply bounded UTF-8 TOML with config_version = 1.")
	}
	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return postV2GenerationConfig{}, errors.New("Cannot read generation config. Supply bounded UTF-8 TOML with config_version = 1.")
	}
	if !exactKeys(raw, "config_version", "candidate_id", "identity_id", "environment_class", "expected_verdict", "profile", "checks", "target", "injection", "review") {
		return postV2GenerationConfig{}, errors.New("Invalid POST JSON generation config keys. Supply only the closed version 1 configuration fields.")
	}
	if raw["config_version"] != int64(generationContractVersion) {
		return postV2GenerationConfig{}, errors.New("Unsupported generation config version. Set config_version = 1.")
	}
	candidateID, ok := nonemptyString(raw["candidate_id"])
	if !ok || !postCandidateIDPattern.MatchString(candidateID) {
		return postV2GenerationConfig{}, errors.New("Invalid generation config candidate_id. Supply the reviewed POST JSON candidate identifier.")
	}
	identityID, ok := nonemptyString(raw["identity_id"])
	if !ok || !validV2Text(identityID) || !v2IdentityPattern.MatchString(identityID) {
		return postV2GenerationConfig{}, errors.New("Invalid generation config identity_id. Use a symbolic Case Schema v2 identity identifier.")
	}
	environmentClass, ok := nonemptyString(raw["environment_class"])
	if !ok || environmentClass != postAllowedEnvironmentClass {
		return postV2GenerationConfig{}, errors.New("POST JSON generation is restricted to environment_class = \"isolated_test\".")
	}
	expectedVerdict, ok := nonemptyString(raw["expected_verdict"])
	if !ok || (expectedVerdict != "not_detected" && expectedVerdict != "inconclusive" && expectedVerdict != "vulnerable") {
		return postV2GenerationConfig{}, errors.New("Invalid generation config expected_verdict. Explicitly set expected_verdict to not_detected, inconclusive, or vulnerable.")
	}
	profileID, ok := nonemptyString(raw["profile"])
	if !ok {
		return postV2GenerationConfig{}, errors.New("Invalid generation config profile. Supply an explicit versioned probe profile identifier.")
	}
	profile, err := sqliprofile.Lookup(profileID)
	if err != nil {
		return postV2GenerationConfig{}, err
	}

	checks, err := parseV2Checks(raw["checks"], profile)
	if err != nil {
		return postV2GenerationConfig{}, err
	}

	targetTable, ok := exactTable(raw["target"], "url", "allowed_origin")
	if !ok {
		return postV2GenerationConfig{}, errors.New("Invalid target config. Supply only url and allowed_origin.")
	}
	targetURL, urlOK := nonemptyString(targetTable["url"])
	allowedOrigin, originOK := nonemptyString(targetTable["allowed_origin"])
	if !urlOK || !originOK || utf8.RuneCountInString(targetURL) > schemaV2MaxURL || utf8.RuneCountInString(allowedOrigin) > schemaV2MaxURL {
		return postV2GenerationConfig{}, errors.New("Invalid target config. Supply bounded url and allowed_origin strings.")
	}
	parsedURL, parsedOrigin, err := httpurl.Parse(targetURL)
	if err != nil || parsedURL.ForceQuery || parsedURL.RawQuery != "" || parsedURL.EscapedPath() == "" {
		return postV2GenerationConfig{}, errors.New("Invalid target URL. Supply an absolute HTTP(S) URL with a literal path and no userinfo, query, or fragment.")
	}
	configuredOrigin, err := httpurl.ParseOrigin(allowedOrigin)
	if err != nil || parsedOrigin != configuredOrigin {
		return postV2GenerationConfig{}, errors.New("Target URL does not match configured allowed_origin.")
	}

	injectionTable, ok := exactTable(raw["injection"], "mode")
	if !ok {
		return postV2GenerationConfig{}, errors.New("Invalid injection config. Supply only mode.")
	}
	modeRaw, modeOK := injectionTable["mode"].(string)
	if !modeOK || sqliprofile.InjectionMode(modeRaw) != sqliprofile.ModeReplace {
		return postV2GenerationConfig{}, errors.New("Invalid POST JSON injection mode. Set injection.mode = \"replace\".")
	}

	reviewTable, ok := exactTable(raw["review"], "side_effect", "side_effect_confirmed", "synthetic_non_secret_values_confirmed")
	if !ok {
		return postV2GenerationConfig{}, errors.New("Invalid review attestation config. Supply side_effect, side_effect_confirmed, and synthetic_non_secret_values_confirmed.")
	}
	sideEffect, seOK := reviewTable["side_effect"].(string)
	seConfirmed, seConfOK := reviewTable["side_effect_confirmed"].(bool)
	nonSecretConfirmed, nsConfOK := reviewTable["synthetic_non_secret_values_confirmed"].(bool)
	if !seOK || sideEffect != "no_side_effect" || !seConfOK || !seConfirmed || !nsConfOK || !nonSecretConfirmed {
		return postV2GenerationConfig{}, errors.New("Generation requires explicit review attestations: side_effect = \"no_side_effect\", side_effect_confirmed = true, and synthetic_non_secret_values_confirmed = true.")
	}

	return postV2GenerationConfig{
		candidateID:      candidateID,
		identityID:       identityID,
		environmentClass: environmentClass,
		expectedVerdict:  expectedVerdict,
		profile:          profile,
		checks:           checks,
		targetURL:        targetURL,
		targetPath:       parsedURL.EscapedPath(),
		allowedOrigin:    allowedOrigin,
	}, nil
}

func containsSurrogate(value any) bool {
	switch node := value.(type) {
	case strictjson.SurrogateString, strictjson.SurrogateObject:
		return true
	case []any:
		for _, item := range node {
			if containsSurrogate(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range node {
			if containsSurrogate(item) {
				return true
			}
		}
	}
	return false
}

func extractPostStringLeaf(root any, pointer string) (string, bool) {
	tokens, ok := postPointerTokens(pointer)
	if !ok {
		return "", false
	}
	cur := root
	for _, token := range tokens {
		switch node := cur.(type) {
		case map[string]any:
			var exists bool
			cur, exists = node[token]
			if !exists {
				return "", false
			}
		case []any:
			if !canonicalDecimal(token) {
				return "", false
			}
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) {
				return "", false
			}
			cur = node[index]
		default:
			return "", false
		}
	}
	s, ok := cur.(string)
	return s, ok && utf8.ValidString(s)
}

func renderPostV2CaseSet(in renderPostV2Input) (GeneratedCaseSet, error) {
	cases := make([]GeneratedCase, 0, len(in.expansions))
	manifestCases := make([]generationManifestRecord, 0, len(in.expansions))

	for _, exp := range in.expansions {
		unitSHA256, err := hashPostV2Unit(in, exp)
		if err != nil {
			return GeneratedCaseSet{}, err
		}
		caseID := "case-" + unitSHA256[:32]
		fileName := caseID + ".toml"
		content, err := renderPostV2CaseTOML(in, exp, caseID)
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

	manifest := postGenerationManifest{
		SchemaVersion:    generationContractVersion,
		ReportType:       postGenerationReportType,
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
		CandidateID:  in.candidateID,
		ProfileID:    in.profileID,
	}, nil
}

func hashPostV2Unit(in renderPostV2Input, exp sqliprofile.Expansion) (string, error) {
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

	unit := map[string]any{
		"version":          json.Number("2"),
		"identity_id":      in.identityID,
		"type":             string(exp.Check),
		"expected_verdict": in.expectedVerdict,
		"request": map[string]any{
			"method":         "POST",
			"url":            in.targetURL,
			"allowed_origin": in.allowedOrigin,
			"json_body":      in.jsonBody,
		},
		"injection": map[string]any{
			"location": "json_body",
			"pointer":  in.concretePointer,
			"mode":     "replace",
		},
		"probes": probesObj,
		"limits": map[string]any{
			"max_requests":        json.Number(strconv.FormatInt(exp.Limits.MaxRequests, 10)),
			"requests_per_second": exp.Limits.RequestsPerSecond,
			"timeout_seconds":     exp.Limits.TimeoutSeconds,
		},
		"approval": map[string]any{
			"candidate_id":                in.candidateID,
			"method":                      "POST",
			"path":                        in.path,
			"operation_pointer":           in.operationPointer,
			"request_body_pointer":        in.requestBodyPointer,
			"operation_definition_sha256": in.operationDefinitionSHA256,
			"baseline_body_sha256":        in.baselineBodySHA256,
			"side_effect":                 "no_side_effect",
			"environment_class":           in.environmentClass,
			"review": map[string]any{
				"schema_version": json.Number(strconv.Itoa(postReviewSchemaVersion)),
				"report_type":    postReviewReportType,
			},
		},
	}

	var buf bytes.Buffer
	if err := strictjson.NewEncoder(&buf, nil).Value(unit); err != nil {
		return "", errors.New("Cannot canonicalize generation unit.")
	}
	return digestBytes(buf.Bytes()), nil
}

func renderPostV2CaseTOML(in renderPostV2Input, exp sqliprofile.Expansion, caseID string) ([]byte, error) {
	var out boundedCaseBuilder
	out.WriteString("version = 2\nidentity_id = ")
	out.WriteTOMLString(in.identityID)
	out.WriteString("\nid = ")
	out.WriteTOMLString(caseID)
	out.WriteString("\ntype = ")
	out.WriteTOMLString(string(exp.Check))
	out.WriteString("\nexpected_verdict = ")
	out.WriteTOMLString(in.expectedVerdict)

	out.WriteString("\n\n[request]\nmethod = \"POST\"\nurl = ")
	out.WriteTOMLString(in.targetURL)
	out.WriteString("\nallowed_origin = ")
	out.WriteTOMLString(in.allowedOrigin)
	out.WriteString("\njson_body = ")
	out.WriteTOMLString(in.jsonBody)

	out.WriteString("\n\n[injection]\nlocation = \"json_body\"\npointer = ")
	out.WriteTOMLString(in.concretePointer)
	out.WriteString("\nmode = \"replace\"")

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

	out.WriteString("\n[approval]\ncandidate_id = ")
	out.WriteTOMLString(in.candidateID)
	out.WriteString("\nmethod = \"POST\"\npath = ")
	out.WriteTOMLString(in.path)
	out.WriteString("\noperation_pointer = ")
	out.WriteTOMLString(in.operationPointer)
	out.WriteString("\nrequest_body_pointer = ")
	out.WriteTOMLString(in.requestBodyPointer)
	out.WriteString("\noperation_definition_sha256 = ")
	out.WriteTOMLString(in.operationDefinitionSHA256)
	out.WriteString("\nbaseline_body_sha256 = ")
	out.WriteTOMLString(in.baselineBodySHA256)
	out.WriteString("\nside_effect = \"no_side_effect\"\nenvironment_class = ")
	out.WriteTOMLString(in.environmentClass)
	out.WriteString("\n\n[approval.review]\nschema_version = 2\nreport_type = \"post_json_discovery_review\"\n")

	if out.overflow || len(out.String()) > schemaV2MaxCaseBytes {
		return nil, errors.New("Generated case exceeds the Case Schema v2 size limit.")
	}
	return []byte(out.String()), nil
}

func canonicalJSONEqual(a, b []byte) (bool, error) {
	va, err := strictjson.Parse(a)
	if err != nil {
		return false, err
	}
	vb, err := strictjson.Parse(b)
	if err != nil {
		return false, err
	}
	var ba, bb bytes.Buffer
	if err := strictjson.NewEncoder(&ba, nil).Value(va); err != nil {
		return false, err
	}
	if err := strictjson.NewEncoder(&bb, nil).Value(vb); err != nil {
		return false, err
	}
	return bytes.Equal(ba.Bytes(), bb.Bytes()), nil
}

func verifyPostInventoryAuthFresh(inventory []byte, candidateID string, currentAuth postAuth) error {
	const errAuthChanged = "POST JSON operation authentication requirements changed since inventory. Regenerate the inventory with vintar inventory-post-json and re-review the candidate."
	supplied, err := strictjson.Parse(inventory)
	if err != nil {
		return errPostStaleInventory
	}
	root, ok := supplied.(map[string]any)
	if !ok {
		return errPostStaleInventory
	}
	operations, ok := root["operations"].([]any)
	if !ok {
		return errPostStaleInventory
	}
	currentBytes, err := json.Marshal(currentAuth)
	if err != nil {
		return errPostStaleInventory
	}
	matches := 0
	for _, rawOp := range operations {
		row, ok := rawOp.(map[string]any)
		if !ok {
			return errPostStaleInventory
		}
		claims, ok := row["review_candidates"].([]any)
		if !ok {
			return errPostStaleInventory
		}
		for _, rawClaim := range claims {
			claim, _ := rawClaim.(map[string]any)
			if claim["candidate_id"] != candidateID {
				continue
			}
			matches++
			suppliedAuth, exists := row["auth"]
			if !exists {
				return errors.New(errAuthChanged)
			}
			var suppliedBuf bytes.Buffer
			if err := strictjson.NewEncoder(&suppliedBuf, nil).Value(suppliedAuth); err != nil {
				return errors.New(errAuthChanged)
			}
			equal, err := canonicalJSONEqual(suppliedBuf.Bytes(), currentBytes)
			if err != nil || !equal {
				return errors.New(errAuthChanged)
			}
		}
	}
	if matches != 1 {
		return errPostStaleInventory
	}
	return nil
}

package authorization

import (
	"crypto/sha256"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/natori-hrj/vintar/internal/httpurl"
	"github.com/pelletier/go-toml/v2"
)

const (
	maxIdentities  = 32
	maxOperations  = 128
	maxStatusCodes = 16
	maxPointers    = 32
	maxURLLength   = 2048
	maxPointerLen  = 512
)

var (
	aliasPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	pointerPattern = regexp.MustCompile(`^(/([^~/]|~[01])*)*$`)
)

// Parse validates one bounded UTF-8 TOML Authorization Case v1 document.
// It performs no network or filesystem I/O and never echoes supplied input in errors.
func Parse(data []byte) (Case, error) {
	if len(data) > MaxCaseBytes || !utf8.Valid(data) {
		return Case{}, errSourceInvalid()
	}
	var root map[string]any
	if err := toml.Unmarshal(data, &root); err != nil {
		return Case{}, errSourceInvalid()
	}
	return validateRoot(root)
}

func validateRoot(root map[string]any) (Case, error) {
	if !hasExactKeys(root, "version", "id", "type", "category", "environment_class", "identities", "operations") {
		return Case{}, errSchemaInvalid()
	}

	var version int64
	var versionIsFloat bool
	switch v := root["version"].(type) {
	case int64:
		if v != CaseVersion {
			return Case{}, errSchemaInvalid()
		}
		version = v
	case float64:
		if v != float64(CaseVersion) {
			return Case{}, errSchemaInvalid()
		}
		version = CaseVersion
		versionIsFloat = true
	default:
		return Case{}, errSchemaInvalid()
	}

	id, ok := parseAlias(root["id"])
	if !ok {
		return Case{}, errSchemaInvalid()
	}

	checkType, ok := root["type"].(string)
	if !ok || checkType != CheckType {
		return Case{}, errSchemaInvalid()
	}

	category, ok := parseCategory(root["category"])
	if !ok {
		return Case{}, errSchemaInvalid()
	}

	envClass, ok := parseAlias(root["environment_class"])
	if !ok {
		return Case{}, errSchemaInvalid()
	}

	identities, identityIDs, err := parseIdentities(root["identities"])
	if err != nil {
		return Case{}, err
	}

	operations, err := parseOperations(root["operations"], identityIDs)
	if err != nil {
		return Case{}, err
	}

	if err := validatePositiveControls(identityIDs, operations); err != nil {
		return Case{}, err
	}

	c := Case{
		version:          version,
		versionIsFloat:   versionIsFloat,
		id:               id,
		checkType:        checkType,
		category:         category,
		environmentClass: envClass,
		identities:       identities,
		operations:       operations,
	}
	c.digest = sha256.Sum256(canonicalCaseJSON(c))
	return c, nil
}

func parseIdentities(raw any) ([]Identity, map[string]struct{}, error) {
	items, ok := raw.([]any)
	if !ok || len(items) < 1 || len(items) > maxIdentities {
		return nil, nil, errSchemaInvalid()
	}
	out := make([]Identity, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || !hasExactKeys(m, "id", "label", "authentication") {
			return nil, nil, errSchemaInvalid()
		}
		id, ok := parseAlias(m["id"])
		if !ok {
			return nil, nil, errSchemaInvalid()
		}
		if _, dup := seen[id]; dup {
			return nil, nil, errSchemaInvalid()
		}
		label, ok := parseAlias(m["label"])
		if !ok {
			return nil, nil, errSchemaInvalid()
		}
		auth, ok := parseAuthMode(m["authentication"])
		if !ok {
			return nil, nil, errSchemaInvalid()
		}
		seen[id] = struct{}{}
		out = append(out, Identity{
			id:             id,
			label:          label,
			authentication: auth,
		})
	}
	return out, seen, nil
}

func parseOperations(raw any, identityIDs map[string]struct{}) ([]Operation, error) {
	items, ok := raw.([]any)
	if !ok || len(items) < 1 || len(items) > maxOperations {
		return nil, errSchemaInvalid()
	}
	out := make([]Operation, 0, len(items))
	seenOpIDs := make(map[string]struct{}, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || !hasExactKeys(m, "id", "identity_id", "resource_id", "control", "expected", "request", "assertions") {
			return nil, errSchemaInvalid()
		}
		opID, ok := parseAlias(m["id"])
		if !ok {
			return nil, errSchemaInvalid()
		}
		if _, dup := seenOpIDs[opID]; dup {
			return nil, errSchemaInvalid()
		}
		seenOpIDs[opID] = struct{}{}

		identityID, ok := parseAlias(m["identity_id"])
		if !ok {
			return nil, errSchemaInvalid()
		}
		if _, exists := identityIDs[identityID]; !exists {
			return nil, errSchemaInvalid()
		}

		resourceID, ok := parseAlias(m["resource_id"])
		if !ok {
			return nil, errSchemaInvalid()
		}

		control, ok := parseControl(m["control"])
		if !ok {
			return nil, errSchemaInvalid()
		}

		expected, ok := parseExpectation(m["expected"])
		if !ok {
			return nil, errSchemaInvalid()
		}
		if control == ControlPositive && expected != ExpectAllow {
			return nil, errSchemaInvalid()
		}

		req, err := parseRequest(m["request"])
		if err != nil {
			return nil, err
		}

		assertions, err := parseAssertions(m["assertions"], expected)
		if err != nil {
			return nil, err
		}

		out = append(out, Operation{
			id:         opID,
			identityID: identityID,
			resourceID: resourceID,
			control:    control,
			expected:   expected,
			request:    req,
			assertions: assertions,
		})
	}
	return out, nil
}

func parseRequest(raw any) (Request, error) {
	m, ok := raw.(map[string]any)
	if !ok || !hasExactKeys(m, "method", "url", "allowed_origin") {
		return Request{}, errSchemaInvalid()
	}

	method, ok := m["method"].(string)
	if !ok || method != string(MethodGET) {
		return Request{}, errSchemaInvalid()
	}

	rawURL, ok := m["url"].(string)
	if !ok || !validBoundedString(rawURL, 1, maxURLLength) {
		return Request{}, errSchemaInvalid()
	}

	rawOrigin, ok := m["allowed_origin"].(string)
	if !ok || !validBoundedString(rawOrigin, 1, maxURLLength) {
		return Request{}, errSchemaInvalid()
	}

	if err := checkDecimalPortRange(rawOrigin); err != nil {
		return Request{}, err
	}
	if err := checkDecimalPortRange(rawURL); err != nil {
		return Request{}, err
	}

	allowedOrigin, err := parseOriginNormalized(rawOrigin)
	if err != nil {
		return Request{}, errSchemaInvalid()
	}

	literalPath, err := validateLiteralRequestURL(rawURL, allowedOrigin)
	if err != nil {
		return Request{}, err
	}

	return Request{
		method:        MethodGET,
		url:           rawURL,
		allowedOrigin: rawOrigin,
		origin:        allowedOrigin,
		path:          literalPath,
	}, nil
}

func checkDecimalPortRange(raw string) error {
	scheme, rest, found := strings.Cut(raw, "://")
	lowerScheme := strings.ToLower(scheme)
	if !found || (lowerScheme != "http" && lowerScheme != "https") {
		return nil
	}
	authority := rest
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}
	if strings.ContainsRune(authority, '@') {
		return nil
	}
	var portStr string
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 || end+1 >= len(authority) || authority[end+1] != ':' {
			return nil
		}
		portStr = authority[end+2:]
	} else {
		colon := strings.LastIndexByte(authority, ':')
		if colon < 0 {
			return nil
		}
		portStr = authority[colon+1:]
	}
	if portStr == "" || !allASCIIDigits(portStr) {
		return nil
	}
	n, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || n == 0 {
		return errOriginPortInvalid()
	}
	return nil
}

func allASCIIDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseOriginNormalized(rawOrigin string) (httpurl.Origin, error) {
	scheme, rest, found := strings.Cut(rawOrigin, "://")
	lowerScheme := strings.ToLower(scheme)
	if !found || (lowerScheme != "http" && lowerScheme != "https") {
		return httpurl.Origin{}, errSchemaInvalid()
	}
	if strings.ContainsAny(rest, "?#") {
		return httpurl.Origin{}, errSchemaInvalid()
	}
	authority := rest
	suffix := ""
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority = rest[:slash]
		suffix = rest[slash:]
	}
	asciiAuthority, ok := normalizeAuthorityASCII(authority)
	if !ok {
		return httpurl.Origin{}, errSchemaInvalid()
	}
	return httpurl.ParseOrigin(lowerScheme + "://" + asciiAuthority + suffix)
}

func validateLiteralRequestURL(rawURL string, expectedOrigin httpurl.Origin) (string, error) {
	scheme, rest, found := strings.Cut(rawURL, "://")
	lowerScheme := strings.ToLower(scheme)
	if !found || (lowerScheme != "http" && lowerScheme != "https") {
		return "", errSchemaInvalid()
	}
	// Reject queries and fragments outright.
	if strings.ContainsAny(rest, "?#") {
		return "", errSchemaInvalid()
	}

	authority := rest
	originalPath := ""
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority = rest[:slash]
		originalPath = rest[slash:]
	}

	asciiAuthority, ok := normalizeAuthorityASCII(authority)
	if !ok {
		return "", errSchemaInvalid()
	}

	urlOrigin, err := httpurl.ParseOrigin(lowerScheme + "://" + asciiAuthority)
	if err != nil || urlOrigin != expectedOrigin {
		return "", errSchemaInvalid()
	}

	lowerPath := strings.ToLower(originalPath)
	if strings.ContainsAny(originalPath, "{}") ||
		strings.Contains(lowerPath, "%7b") ||
		strings.Contains(lowerPath, "%7d") {
		return "", errPathTemplateUnsupported()
	}

	dotDecoded := strings.ReplaceAll(lowerPath, "%2e", ".")
	for segment := range strings.SplitSeq(dotDecoded, "/") {
		if segment == "." || segment == ".." {
			return "", errPathDotSegmentUnsupported()
		}
	}

	if originalPath == "" || !httpurl.ValidPath(originalPath) {
		return "", errRequestTargetChanged()
	}

	normalizedURL := lowerScheme + "://" + asciiAuthority + originalPath
	parsed, parsedOrigin, err := httpurl.Parse(normalizedURL)
	if err != nil || parsedOrigin != expectedOrigin || parsed.ForceQuery || parsed.RawQuery != "" {
		return "", errRequestTargetChanged()
	}
	if parsed.EscapedPath() != originalPath {
		return "", errRequestTargetChanged()
	}
	return originalPath, nil
}

func parseAssertions(raw any, expected Expectation) (Assertions, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return Assertions{}, errSchemaInvalid()
	}

	_, hasMediaType := m["media_type"]
	expectedKeys := 4
	if hasMediaType {
		expectedKeys = 5
	}
	if len(m) != expectedKeys {
		return Assertions{}, errSchemaInvalid()
	}
	for _, key := range []string{"status_codes", "required_json_pointers", "forbidden_json_pointers", "allow_empty_body"} {
		if _, present := m[key]; !present {
			return Assertions{}, errSchemaInvalid()
		}
	}

	statusCodes, statusCodeIsFloat, err := parseStatusCodes(m["status_codes"])
	if err != nil {
		return Assertions{}, err
	}

	var mediaType string
	if hasMediaType {
		mt, ok := m["media_type"].(string)
		if !ok || mt != MediaTypeJSON {
			return Assertions{}, errSchemaInvalid()
		}
		mediaType = mt
	}

	requiredPointers, err := parseJSONPointers(m["required_json_pointers"])
	if err != nil {
		return Assertions{}, err
	}
	forbiddenPointers, err := parseJSONPointers(m["forbidden_json_pointers"])
	if err != nil {
		return Assertions{}, err
	}

	// Required and forbidden pointer sets must be disjoint.
	if len(requiredPointers) > 0 && len(forbiddenPointers) > 0 {
		seen := make(map[string]struct{}, len(requiredPointers))
		for _, p := range requiredPointers {
			seen[p] = struct{}{}
		}
		for _, p := range forbiddenPointers {
			if _, dup := seen[p]; dup {
				return Assertions{}, errSchemaInvalid()
			}
		}
	}

	if (len(requiredPointers) > 0 || len(forbiddenPointers) > 0) && (!hasMediaType || mediaType != MediaTypeJSON) {
		return Assertions{}, errSchemaInvalid()
	}

	allowEmpty, ok := m["allow_empty_body"].(bool)
	if !ok {
		return Assertions{}, errSchemaInvalid()
	}

	if expected == ExpectDeny {
		for _, code := range statusCodes {
			if code >= 200 && code <= 299 {
				return Assertions{}, errDenySuccessStatusUnsupported()
			}
		}
		if len(forbiddenPointers) == 0 && !allowEmpty {
			return Assertions{}, errDenyBodyAssertionRequired()
		}
	}

	return Assertions{
		statusCodes:           statusCodes,
		statusCodeIsFloat:     statusCodeIsFloat,
		mediaType:             mediaType,
		hasMediaType:          hasMediaType,
		requiredJSONPointers:  requiredPointers,
		forbiddenJSONPointers: forbiddenPointers,
		allowEmptyBody:        allowEmpty,
	}, nil
}

func parseStatusCodes(raw any) ([]int, []bool, error) {
	items, ok := raw.([]any)
	if !ok || len(items) < 1 || len(items) > maxStatusCodes {
		return nil, nil, errSchemaInvalid()
	}
	out := make([]int, 0, len(items))
	isFloat := make([]bool, 0, len(items))
	seen := make(map[int]struct{}, len(items))
	for _, item := range items {
		var code int
		var floatForm bool
		switch v := item.(type) {
		case int64:
			if v < 100 || v > 599 {
				return nil, nil, errSchemaInvalid()
			}
			code = int(v)
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < 100 || v > 599 {
				return nil, nil, errSchemaInvalid()
			}
			code = int(v)
			floatForm = true
		default:
			return nil, nil, errSchemaInvalid()
		}
		if _, dup := seen[code]; dup {
			return nil, nil, errSchemaInvalid()
		}
		seen[code] = struct{}{}
		out = append(out, code)
		isFloat = append(isFloat, floatForm)
	}
	return out, isFloat, nil
}

func parseJSONPointers(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok || len(items) > maxPointers {
		return nil, errSchemaInvalid()
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		p, ok := item.(string)
		if !ok || utf8.RuneCountInString(p) > maxPointerLen || !pointerPattern.MatchString(p) {
			return nil, errSchemaInvalid()
		}
		if _, dup := seen[p]; dup {
			return nil, errSchemaInvalid()
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

type identityOriginKey struct {
	identityID string
	origin     httpurl.Origin
}

func validatePositiveControls(declaredIdentities map[string]struct{}, operations []Operation) error {
	usedPairs := make(map[identityOriginKey]struct{}, len(operations))
	positivePairs := make(map[identityOriginKey]struct{}, len(operations))
	usedIdentities := make(map[string]struct{}, len(declaredIdentities))

	for _, op := range operations {
		key := identityOriginKey{identityID: op.identityID, origin: op.request.origin}
		usedPairs[key] = struct{}{}
		usedIdentities[op.identityID] = struct{}{}
		if op.control == ControlPositive {
			positivePairs[key] = struct{}{}
		}
	}

	if len(usedIdentities) != len(declaredIdentities) {
		return errPositiveControlRequired()
	}
	if len(usedPairs) != len(positivePairs) {
		return errPositiveControlRequired()
	}
	for key := range usedPairs {
		if _, ok := positivePairs[key]; !ok {
			return errPositiveControlRequired()
		}
	}
	return nil
}

func hasExactKeys(m map[string]any, keys ...string) bool {
	if m == nil || len(m) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, present := m[key]; !present {
			return false
		}
	}
	return true
}

func parseAlias(raw any) (string, bool) {
	s, ok := raw.(string)
	if !ok || len(s) == 0 || len(s) > 64 || !aliasPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func validBoundedString(s string, minLen, maxLen int) bool {
	n := utf8.RuneCountInString(s)
	return minLen <= n && n <= maxLen
}

func parseCategory(raw any) (Category, bool) {
	s, ok := raw.(string)
	if !ok {
		return "", false
	}
	switch Category(s) {
	case CategoryIDOR,
		CategoryBOLA,
		CategoryBFLA,
		CategoryHorizontalEscalation,
		CategoryVerticalEscalation,
		CategoryBrokenAccessControl,
		CategoryTenantIsolation,
		CategoryUnauthenticatedAccess:
		return Category(s), true
	default:
		return "", false
	}
}

func parseAuthMode(raw any) (AuthenticationMode, bool) {
	s, ok := raw.(string)
	if !ok {
		return "", false
	}
	switch AuthenticationMode(s) {
	case AuthRequired, AuthNone:
		return AuthenticationMode(s), true
	default:
		return "", false
	}
}

func parseControl(raw any) (ControlKind, bool) {
	s, ok := raw.(string)
	if !ok {
		return "", false
	}
	switch ControlKind(s) {
	case ControlPositive, ControlNegative:
		return ControlKind(s), true
	default:
		return "", false
	}
}

func parseExpectation(raw any) (Expectation, bool) {
	s, ok := raw.(string)
	if !ok {
		return "", false
	}
	switch Expectation(s) {
	case ExpectAllow, ExpectDeny:
		return Expectation(s), true
	default:
		return "", false
	}
}

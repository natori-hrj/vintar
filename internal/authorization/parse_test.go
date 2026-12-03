package authorization_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/httpurl"
	"github.com/pelletier/go-toml/v2"
)

const validCaseTOML = `
version = 1
id = "tenant-document-read"
type = "authorization.access"
category = "tenant_isolation"
environment_class = "ci-isolated"

[[identities]]
id = "tenant-a-reader"
label = "reader-a"
authentication = "required"

[[identities]]
id = "public-user"
label = "public-user"
authentication = "none"

[[operations]]
id = "tenant-a-control"
identity_id = "tenant-a-reader"
resource_id = "own-document"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "https://placeholder.invalid/documents/own"
allowed_origin = "https://placeholder.invalid"
[operations.assertions]
status_codes = [200]
media_type = "application/json"
required_json_pointers = ["/document"]
forbidden_json_pointers = []
allow_empty_body = false

[[operations]]
id = "tenant-a-deny"
identity_id = "tenant-a-reader"
resource_id = "other-document"
control = "negative"
expected = "deny"
[operations.request]
method = "GET"
url = "https://placeholder.invalid/documents/other"
allowed_origin = "https://placeholder.invalid"
[operations.assertions]
status_codes = [403, 404]
media_type = "application/json"
required_json_pointers = []
forbidden_json_pointers = ["/document"]
allow_empty_body = false

[[operations]]
id = "public-control"
identity_id = "public-user"
resource_id = "health"
control = "positive"
expected = "allow"
[operations.request]
method = "GET"
url = "https://placeholder.invalid/health"
allowed_origin = "https://placeholder.invalid"
[operations.assertions]
status_codes = [200]
required_json_pointers = []
forbidden_json_pointers = []
allow_empty_body = true
`

func TestParseValidCaseAndImmutability(t *testing.T) {
	c, err := authorization.Parse([]byte(validCaseTOML))
	if err != nil {
		t.Fatalf("Parse valid case: %v", err)
	}

	if c.Version() != authorization.CaseVersion {
		t.Fatalf("Version = %d; want %d", c.Version(), authorization.CaseVersion)
	}
	if c.ID() != "tenant-document-read" {
		t.Fatalf("ID = %q; want tenant-document-read", c.ID())
	}
	if c.Type() != authorization.CheckType {
		t.Fatalf("Type = %q; want %q", c.Type(), authorization.CheckType)
	}
	if c.Category() != authorization.CategoryTenantIsolation {
		t.Fatalf("Category = %q; want %q", c.Category(), authorization.CategoryTenantIsolation)
	}
	if c.EnvironmentClass() != "ci-isolated" {
		t.Fatalf("EnvironmentClass = %q; want ci-isolated", c.EnvironmentClass())
	}
	if len(c.SHA256()) != 64 {
		t.Fatalf("SHA256 len = %d; want 64", len(c.SHA256()))
	}
	rawDigest := c.SHA256Bytes()
	if hex.EncodeToString(rawDigest[:]) != c.SHA256() {
		t.Fatalf("SHA256Bytes mismatch with SHA256")
	}

	// Formatting any model type with %v, %+v, %#v, or %s must not leak URLs, paths, or JSON pointers.
	leakedCanaries := []string{"placeholder.invalid", "/documents/own", "/document", "tenant-a-reader"}
	values := []any{
		c,
		c.Identities()[0],
		c.Operations()[0],
		c.Operations()[0].Request(),
		c.Operations()[0].Assertions(),
	}
	verbs := []string{"%v", "%+v", "%#v", "%s"}
	for _, val := range values {
		for _, verb := range verbs {
			out := fmt.Sprintf(verb, val)
			for _, canary := range leakedCanaries {
				if strings.Contains(out, canary) {
					t.Fatalf("fmt.Sprintf(%q, %T) leaked %q: %s", verb, val, canary, out)
				}
			}
		}
	}

	identities := c.Identities()
	if len(identities) != 2 {
		t.Fatalf("len(Identities) = %d; want 2", len(identities))
	}
	if identities[0].ID() != "tenant-a-reader" || identities[0].Authentication() != authorization.AuthRequired {
		t.Fatalf("unexpected identity[0]: %+v", identities[0])
	}
	if identities[1].ID() != "public-user" || identities[1].Authentication() != authorization.AuthNone {
		t.Fatalf("unexpected identity[1]: %+v", identities[1])
	}

	ops := c.Operations()
	if len(ops) != 3 {
		t.Fatalf("len(Operations) = %d; want 3", len(ops))
	}
	if ops[0].Request().Method() != authorization.MethodGET || ops[0].Request().Path() != "/documents/own" {
		t.Fatalf("unexpected op[0] request: method=%q path=%q", ops[0].Request().Method(), ops[0].Request().Path())
	}
	if mt, ok := ops[0].Assertions().MediaType(); !ok || mt != authorization.MediaTypeJSON {
		t.Fatalf("unexpected op[0] media type: %q (%v)", mt, ok)
	}
	if _, ok := ops[2].Assertions().MediaType(); ok {
		t.Fatalf("op[2] should omit media_type")
	}

	// Mutating returned slices must not mutate Case internals.
	identities[0] = authorization.Identity{}
	ops[0] = authorization.Operation{}
	codes := c.Operations()[1].Assertions().StatusCodes()
	codes[0] = 999
	reqPtrs := c.Operations()[0].Assertions().RequiredJSONPointers()
	reqPtrs[0] = "/mutated"
	forbPtrs := c.Operations()[1].Assertions().ForbiddenJSONPointers()
	forbPtrs[0] = "/mutated"

	if c.Identities()[0].ID() != "tenant-a-reader" {
		t.Fatal("Case.Identities was mutated through returned slice")
	}
	if c.Operations()[0].ID() != "tenant-a-control" {
		t.Fatal("Case.Operations was mutated through returned slice")
	}
	if c.Operations()[1].Assertions().StatusCodes()[0] != 403 {
		t.Fatal("Assertions.StatusCodes was mutated through returned slice")
	}
	if c.Operations()[0].Assertions().RequiredJSONPointers()[0] != "/document" {
		t.Fatal("Assertions.RequiredJSONPointers was mutated through returned slice")
	}
	if c.Operations()[1].Assertions().ForbiddenJSONPointers()[0] != "/document" {
		t.Fatal("Assertions.ForbiddenJSONPointers was mutated through returned slice")
	}
}

func TestCanonicalDigestIsDeterministicAndMatchesJSON(t *testing.T) {
	first, err := authorization.Parse([]byte(validCaseTOML))
	if err != nil {
		t.Fatalf("first Parse: %v", err)
	}

	// Same logical case with reordered keys, comments, and whitespace.
	reordered := `
# Comment that does not affect canonical digest
environment_class = "ci-isolated"
category = "tenant_isolation"
type = "authorization.access"
id = "tenant-document-read"
version = 1

[[identities]]
authentication = "required"
label = "reader-a"
id = "tenant-a-reader"

[[identities]]
authentication = "none"
label = "public-user"
id = "public-user"

[[operations]]
expected = "allow"
control = "positive"
resource_id = "own-document"
identity_id = "tenant-a-reader"
id = "tenant-a-control"
[operations.assertions]
allow_empty_body = false
forbidden_json_pointers = []
required_json_pointers = ["/document"]
media_type = "application/json"
status_codes = [200]
[operations.request]
allowed_origin = "https://placeholder.invalid"
url = "https://placeholder.invalid/documents/own"
method = "GET"

[[operations]]
expected = "deny"
control = "negative"
resource_id = "other-document"
identity_id = "tenant-a-reader"
id = "tenant-a-deny"
[operations.assertions]
allow_empty_body = false
forbidden_json_pointers = ["/document"]
required_json_pointers = []
media_type = "application/json"
status_codes = [403, 404]
[operations.request]
allowed_origin = "https://placeholder.invalid"
url = "https://placeholder.invalid/documents/other"
method = "GET"

[[operations]]
expected = "allow"
control = "positive"
resource_id = "health"
identity_id = "public-user"
id = "public-control"
[operations.assertions]
allow_empty_body = true
forbidden_json_pointers = []
required_json_pointers = []
status_codes = [200]
[operations.request]
allowed_origin = "https://placeholder.invalid"
url = "https://placeholder.invalid/health"
method = "GET"
`
	second, err := authorization.Parse([]byte(reordered))
	if err != nil {
		t.Fatalf("second Parse: %v", err)
	}
	if first.SHA256() != second.SHA256() {
		t.Fatalf("canonical digest differed for equivalent TOML:\nfirst:  %s\nsecond: %s", first.SHA256(), second.SHA256())
	}

	// Cross-check against standard JSON marshaling of the decoded map (ASCII-only fixture).
	var raw map[string]any
	if err := toml.Unmarshal([]byte(validCaseTOML), &raw); err != nil {
		t.Fatalf("toml.Unmarshal: %v", err)
	}
	expectedJSON, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	wantSum := sha256.Sum256(expectedJSON)
	if first.SHA256() != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("canonical digest = %s; want %s", first.SHA256(), hex.EncodeToString(wantSum[:]))
	}

	// Changing a single field changes the digest.
	modified := strings.Replace(validCaseTOML, `id = "tenant-document-read"`, `id = "tenant-document-write"`, 1)
	third, err := authorization.Parse([]byte(modified))
	if err != nil {
		t.Fatalf("third Parse: %v", err)
	}
	if first.SHA256() == third.SHA256() {
		t.Fatal("modifying case ID did not change canonical digest")
	}

	// Verify exact parity with Python json.dumps(..., ensure_ascii=True, sort_keys=True, separators=(",", ":"))
	// for integer version = 1 vs float version = 1.0.
	const wantV1Digest = "e082cad210dd7d3b9fe73bb5dfe7b70508d898c1cc81b3d90223e365561f42fb"
	const wantV1FloatDigest = "dbb2806c3d31f3ca4234d6422bc18a2e0b55df70122ed9ea1b39eb652f09f990"
	if first.SHA256() != wantV1Digest {
		t.Fatalf("v1 digest = %s; want Python reference %s", first.SHA256(), wantV1Digest)
	}
	floatVersionCase, err := authorization.Parse([]byte(strings.Replace(validCaseTOML, "version = 1", "version = 1.0", 1)))
	if err != nil {
		t.Fatalf("Parse version = 1.0: %v", err)
	}
	if floatVersionCase.Version() != authorization.CaseVersion {
		t.Fatalf("Version() = %d; want %d", floatVersionCase.Version(), authorization.CaseVersion)
	}
	if floatVersionCase.SHA256() != wantV1FloatDigest {
		t.Fatalf("v1.0 digest = %s; want Python reference %s", floatVersionCase.SHA256(), wantV1FloatDigest)
	}
	if first.SHA256() == floatVersionCase.SHA256() {
		t.Fatal("version = 1 and version = 1.0 must produce distinct canonical digests")
	}
}

func TestParseUnicodeIDNHostAndDigestCompatibility(t *testing.T) {
	const wantUnicodeDigest = "28cceefbf08c4a1fc9cbc1fc2b5e50853f050c77aee65d0e22422683d8300dfd"
	const wantPunycodeDigest = "b667e2bf7d17d5f7634f2bd0091380741a5943ad6859a0051daf193d219698aa"

	unicodeSrc := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "bücher.invalid")
	unicodeCase, err := authorization.Parse([]byte(unicodeSrc))
	if err != nil {
		t.Fatalf("Parse Unicode IDN host: %v", err)
	}
	req := unicodeCase.Operations()[0].Request()
	if req.Origin() != (httpurl.Origin{Scheme: "https", Host: "xn--bcher-kva.invalid", Port: 443}) {
		t.Fatalf("Origin = %+v; want Punycode-normalized origin", req.Origin())
	}
	if req.URL() != "https://bücher.invalid/documents/own" {
		t.Fatalf("URL = %q; want original Unicode spelling", req.URL())
	}
	if req.AllowedOrigin() != "https://bücher.invalid" {
		t.Fatalf("AllowedOrigin = %q; want original Unicode spelling", req.AllowedOrigin())
	}
	if unicodeCase.SHA256() != wantUnicodeDigest {
		t.Fatalf("Unicode IDN digest = %s; want Python reference %s", unicodeCase.SHA256(), wantUnicodeDigest)
	}

	punycodeSrc := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "xn--bcher-kva.invalid")
	punycodeCase, err := authorization.Parse([]byte(punycodeSrc))
	if err != nil {
		t.Fatalf("Parse Punycode host: %v", err)
	}
	if punycodeCase.Operations()[0].Request().Origin() != req.Origin() {
		t.Fatalf("Punycode and Unicode IDN origins must normalize to the same Origin")
	}
	if punycodeCase.SHA256() != wantPunycodeDigest {
		t.Fatalf("Punycode digest = %s; want Python reference %s", punycodeCase.SHA256(), wantPunycodeDigest)
	}
	if unicodeCase.SHA256() == punycodeCase.SHA256() {
		t.Fatal("Unicode IDN and Punycode spellings must produce distinct canonical digests")
	}

	// Mixed spelling (Unicode URL with Punycode allowed_origin) matches normalized origin.
	mixedSrc := strings.Replace(punycodeSrc, "https://xn--bcher-kva.invalid/documents/own", "https://bücher.invalid/documents/own", 1)
	if _, err := authorization.Parse([]byte(mixedSrc)); err != nil {
		t.Fatalf("Parse mixed Unicode URL and Punycode allowed_origin: %v", err)
	}

	// Unicode label separators (U+3002, U+FF0E, U+FF61) normalize to the same origin as ASCII ".".
	for _, sep := range []string{"。", "．", "｡"} {
		sepURL := "https://例え" + sep + "テスト/documents/own"
		base := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "例え.テスト")
		sepSrc := strings.Replace(base, "https://例え.テスト/documents/own", sepURL, 1)
		sepCase, err := authorization.Parse([]byte(sepSrc))
		if err != nil {
			t.Fatalf("Parse Unicode label separator %q: %v", sep, err)
		}
		if got := sepCase.Operations()[0].Request().Origin(); got != (httpurl.Origin{Scheme: "https", Host: "xn--r8jz45g.xn--zckzah", Port: 443}) {
			t.Fatalf("Origin for separator %q = %+v; want xn--r8jz45g.xn--zckzah", sep, got)
		}
		if got := sepCase.Operations()[0].Request().URL(); got != sepURL {
			t.Fatalf("URL for separator %q = %q; want original spelling %q", sep, got, sepURL)
		}
	}

	// Dotted capital İ (U+0130) must NOT match ASCII i under IDNA2008.
	dottedVsASCII := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "iü.invalid"),
		"https://iü.invalid/documents/own",
		"https://İü.invalid/documents/own",
		1,
	)
	_, err = authorization.Parse([]byte(dottedVsASCII))
	assertCode(t, err, authorization.CodeSchemaInvalid, "İü.invalid")

	// Nontransitional IDNA2008: faß.invalid must NOT match fass.invalid.
	sharpSVsSS := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "fass.invalid"),
		"https://fass.invalid/documents/own",
		"https://faß.invalid/documents/own",
		1,
	)
	_, err = authorization.Parse([]byte(sharpSVsSS))
	assertCode(t, err, authorization.CodeSchemaInvalid, "faß.invalid")

	// Disallowed IDNA2008 symbol host (U+2603 SNOWMAN) must be rejected in both Unicode and A-label forms.
	snowmanSrc := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "☃.invalid")
	_, err = authorization.Parse([]byte(snowmanSrc))
	assertCode(t, err, authorization.CodeSchemaInvalid, "☃.invalid")

	snowmanPunycodeSrc := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "xn--n3h.invalid")
	_, err = authorization.Parse([]byte(snowmanPunycodeSrc))
	assertCode(t, err, authorization.CodeSchemaInvalid, "xn--n3h.invalid")

	// Fullwidth Latin letters must NOT be width-mapped to ASCII hosts.
	fullwidthVsASCII := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "f.invalid"),
		"https://f.invalid/documents/own",
		"https://Ｆ.invalid/documents/own",
		1,
	)
	_, err = authorization.Parse([]byte(fullwidthVsASCII))
	assertCode(t, err, authorization.CodeSchemaInvalid, "Ｆ.invalid")

	fullwidthSame := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "Ｆ.invalid")
	_, err = authorization.Parse([]byte(fullwidthSame))
	assertCode(t, err, authorization.CodeSchemaInvalid, "Ｆ.invalid")

	// RFC 5892 CONTEXTO middle dot (U+00B7): valid between 'l' (l·l.invalid), invalid otherwise (a·b.invalid).
	validMiddleDot := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "l·l.invalid")
	middleDotCase, err := authorization.Parse([]byte(validMiddleDot))
	if err != nil {
		t.Fatalf("Parse valid Catalan middle dot host l·l.invalid: %v", err)
	}
	if got := middleDotCase.Operations()[0].Request().Origin(); got != (httpurl.Origin{Scheme: "https", Host: "xn--ll-0ea.invalid", Port: 443}) {
		t.Fatalf("Origin for l·l.invalid = %+v; want xn--ll-0ea.invalid", got)
	}

	invalidMiddleDot := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "a·b.invalid")
	_, err = authorization.Parse([]byte(invalidMiddleDot))
	assertCode(t, err, authorization.CodeSchemaInvalid, "a·b.invalid")

	// Cherokee ACE decode followed by lowercase must be rejected.
	cherokeeACE := strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "xn--78d4z.invalid")
	_, err = authorization.Parse([]byte(cherokeeACE))
	assertCode(t, err, authorization.CodeSchemaInvalid, "xn--78d4z.invalid")

	// Greek final sigma: AΣ.0invalid matches aς.0invalid, not aσ.0invalid; AΣ.invalid matches aσ.invalid, not aς.invalid.
	finalSigmaMatch := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "aς.0invalid"),
		"https://aς.0invalid/documents/own",
		"https://AΣ.0invalid/documents/own",
		1,
	)
	if _, err := authorization.Parse([]byte(finalSigmaMatch)); err != nil {
		t.Fatalf("Parse AΣ.0invalid vs aς.0invalid: %v", err)
	}
	finalSigmaMismatch := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "aσ.0invalid"),
		"https://aσ.0invalid/documents/own",
		"https://AΣ.0invalid/documents/own",
		1,
	)
	_, err = authorization.Parse([]byte(finalSigmaMismatch))
	assertCode(t, err, authorization.CodeSchemaInvalid, "AΣ.0invalid")

	ordinarySigmaMatch := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "aσ.invalid"),
		"https://aσ.invalid/documents/own",
		"https://AΣ.invalid/documents/own",
		1,
	)
	if _, err := authorization.Parse([]byte(ordinarySigmaMatch)); err != nil {
		t.Fatalf("Parse AΣ.invalid vs aσ.invalid: %v", err)
	}

	// Trailing dot on IDN: 例え。テスト。 matches xn--r8jz45g.xn--zckzah., and differs from 例え.テスト.
	trailingDotMatch := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "xn--r8jz45g.xn--zckzah."),
		"https://xn--r8jz45g.xn--zckzah./documents/own",
		"https://例え。テスト。/documents/own",
		1,
	)
	trailingCase, err := authorization.Parse([]byte(trailingDotMatch))
	if err != nil {
		t.Fatalf("Parse 例え。テスト。 vs xn--r8jz45g.xn--zckzah.: %v", err)
	}
	if got := trailingCase.Operations()[0].Request().Origin(); got != (httpurl.Origin{Scheme: "https", Host: "xn--r8jz45g.xn--zckzah.", Port: 443}) {
		t.Fatalf("Origin for trailing dot IDN = %+v; want xn--r8jz45g.xn--zckzah.", got)
	}
	trailingDotMismatch := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "例え.テスト"),
		"https://例え.テスト/documents/own",
		"https://例え.テスト./documents/own",
		1,
	)
	_, err = authorization.Parse([]byte(trailingDotMismatch))
	assertCode(t, err, authorization.CodeSchemaInvalid, "例え.テスト.")

	// Kelvin sign (U+212A) lowercases to 'k'.
	kelvinMatch := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "k.invalid"),
		"https://k.invalid/documents/own",
		"https://K.invalid/documents/own",
		1,
	)
	if _, err := authorization.Parse([]byte(kelvinMatch)); err != nil {
		t.Fatalf("Parse K.invalid vs k.invalid: %v", err)
	}

	// Stream-safe NFC must not reject valid long combining mark sequences.
	longCombining1 := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "xn--1ca20iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.invalid"),
		"https://xn--1ca20iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.invalid/documents/own",
		"https://á́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́.invalid/documents/own",
		1,
	)
	if _, err := authorization.Parse([]byte(longCombining1)); err != nil {
		t.Fatalf("Parse long combining mark host: %v", err)
	}
	longCombining2 := strings.Replace(
		strings.ReplaceAll(validCaseTOML, "placeholder.invalid", "xn--aa-8tbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa154e.invalid"),
		"https://xn--aa-8tbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa154e.invalid/documents/own",
		"https://aΣ́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́́a.invalid/documents/own",
		1,
	)
	if _, err := authorization.Parse([]byte(longCombining2)); err != nil {
		t.Fatalf("Parse long sigma combining mark host: %v", err)
	}
}

func TestParsePreservesPercentEncodedLiteralPathAndOriginDefaults(t *testing.T) {
	encoded := strings.Replace(validCaseTOML, "/documents/own", "/documents/own%20document", 1)
	c, err := authorization.Parse([]byte(encoded))
	if err != nil {
		t.Fatalf("Parse percent-encoded path: %v", err)
	}
	if got := c.Operations()[0].Request().Path(); got != "/documents/own%20document" {
		t.Fatalf("Path = %q; want /documents/own%%20document", got)
	}

	implicitHTTPS := c.Operations()[0].Request().Origin()
	explicitHTTPSCase, err := authorization.Parse([]byte(strings.ReplaceAll(validCaseTOML, "https://placeholder.invalid", "https://placeholder.invalid:443")))
	if err != nil {
		t.Fatalf("Parse explicit https port: %v", err)
	}
	if implicitHTTPS != explicitHTTPSCase.Operations()[0].Request().Origin() {
		t.Fatalf("implicit and explicit :443 origins differed")
	}
	if implicitHTTPS != (httpurl.Origin{Scheme: "https", Host: "placeholder.invalid", Port: 443}) {
		t.Fatalf("unexpected https origin: %+v", implicitHTTPS)
	}

	implicitHTTPCase, err := authorization.Parse([]byte(strings.ReplaceAll(validCaseTOML, "https://placeholder.invalid", "http://placeholder.invalid")))
	if err != nil {
		t.Fatalf("Parse implicit http: %v", err)
	}
	explicitHTTPCase, err := authorization.Parse([]byte(strings.ReplaceAll(validCaseTOML, "https://placeholder.invalid", "http://placeholder.invalid:80")))
	if err != nil {
		t.Fatalf("Parse explicit http port: %v", err)
	}
	if implicitHTTPCase.Operations()[0].Request().Origin() != explicitHTTPCase.Operations()[0].Request().Origin() {
		t.Fatalf("implicit and explicit :80 origins differed")
	}
	if implicitHTTPCase.Operations()[0].Request().Origin().Port != 80 {
		t.Fatalf("http default port = %d; want 80", implicitHTTPCase.Operations()[0].Request().Origin().Port)
	}

	// Uppercase URL scheme is accepted just like httpurl.Parse, while preserving the original URL spelling.
	upperScheme := strings.Replace(validCaseTOML, `url = "https://placeholder.invalid/documents/own"`, `url = "HTTPS://placeholder.invalid/documents/own"`, 1)
	upperCase, err := authorization.Parse([]byte(upperScheme))
	if err != nil {
		t.Fatalf("Parse uppercase HTTPS scheme: %v", err)
	}
	if got := upperCase.Operations()[0].Request().URL(); got != "HTTPS://placeholder.invalid/documents/own" {
		t.Fatalf("URL = %q; want original uppercase spelling", got)
	}
	if got := upperCase.Operations()[0].Request().Origin(); got != (httpurl.Origin{Scheme: "https", Host: "placeholder.invalid", Port: 443}) {
		t.Fatalf("Origin = %+v; want normalized https origin", got)
	}
	var upperRaw map[string]any
	if err := toml.Unmarshal([]byte(upperScheme), &upperRaw); err != nil {
		t.Fatalf("toml.Unmarshal upperScheme: %v", err)
	}
	upperJSON, err := json.Marshal(upperRaw)
	if err != nil {
		t.Fatalf("json.Marshal upperScheme: %v", err)
	}
	wantUpperSum := sha256.Sum256(upperJSON)
	if upperCase.SHA256() != hex.EncodeToString(wantUpperSum[:]) {
		t.Fatalf("uppercase scheme digest = %s; want %s", upperCase.SHA256(), hex.EncodeToString(wantUpperSum[:]))
	}
}

func TestParseAllCategoriesAndValidPointers(t *testing.T) {
	categories := []authorization.Category{
		authorization.CategoryIDOR,
		authorization.CategoryBOLA,
		authorization.CategoryBFLA,
		authorization.CategoryHorizontalEscalation,
		authorization.CategoryVerticalEscalation,
		authorization.CategoryBrokenAccessControl,
		authorization.CategoryTenantIsolation,
		authorization.CategoryUnauthenticatedAccess,
	}
	for _, cat := range categories {
		src := strings.Replace(validCaseTOML, `category = "tenant_isolation"`, fmt.Sprintf(`category = %q`, cat), 1)
		c, err := authorization.Parse([]byte(src))
		if err != nil {
			t.Fatalf("category %q rejected: %v", cat, err)
		}
		if c.Category() != cat {
			t.Fatalf("Category = %q; want %q", c.Category(), cat)
		}
	}

	// RFC 6901 root pointer "" and escaped ~0 / ~1 tokens.
	escapedPtr := strings.Replace(validCaseTOML, `required_json_pointers = ["/document"]`, `required_json_pointers = ["", "/a~1b/c~0d"]`, 1)
	if _, err := authorization.Parse([]byte(escapedPtr)); err != nil {
		t.Fatalf("valid RFC 6901 pointers rejected: %v", err)
	}

	// Deny with explicit allow_empty_body = true and no forbidden pointers.
	emptyDeny := strings.Replace(
		validCaseTOML,
		"forbidden_json_pointers = [\"/document\"]\nallow_empty_body = false",
		"forbidden_json_pointers = []\nallow_empty_body = true",
		1,
	)
	c, err := authorization.Parse([]byte(emptyDeny))
	if err != nil {
		t.Fatalf("deny with allow_empty_body=true rejected: %v", err)
	}
	if !c.Operations()[1].Assertions().AllowEmptyBody() {
		t.Fatal("expected AllowEmptyBody() == true")
	}
}

func TestParseSizeLimitBoundary(t *testing.T) {
	pad := strings.Repeat(" ", authorization.MaxCaseBytes-len(validCaseTOML))
	atLimit := []byte(validCaseTOML + pad)
	if len(atLimit) != authorization.MaxCaseBytes {
		t.Fatalf("len(atLimit) = %d; want %d", len(atLimit), authorization.MaxCaseBytes)
	}
	if _, err := authorization.Parse(atLimit); err != nil {
		t.Fatalf("exact 64 KiB case rejected: %v", err)
	}

	overLimit := append(atLimit, ' ')
	_, err := authorization.Parse(overLimit)
	assertCode(t, err, authorization.CodeSourceInvalid, "")

	// 2048-character request.url is accepted; 2049-character request.url is rejected.
	const originPrefix = "https://placeholder.invalid/"
	url2048 := originPrefix + strings.Repeat("a", 2048-len(originPrefix))
	url2049 := originPrefix + strings.Repeat("a", 2049-len(originPrefix))
	if len(url2048) != 2048 || len(url2049) != 2049 {
		t.Fatalf("unexpected URL boundary lengths: %d, %d", len(url2048), len(url2049))
	}
	atURLLimit := strings.Replace(validCaseTOML, "https://placeholder.invalid/documents/own", url2048, 1)
	if _, err := authorization.Parse([]byte(atURLLimit)); err != nil {
		t.Fatalf("2048-char request.url rejected: %v", err)
	}
	overURLLimit := strings.Replace(validCaseTOML, "https://placeholder.invalid/documents/own", url2049, 1)
	_, err = authorization.Parse([]byte(overURLLimit))
	assertCode(t, err, authorization.CodeSchemaInvalid, "")
}

func TestParseNegativeCases(t *testing.T) {
	cases := []struct {
		name   string
		source []byte
		code   authorization.ValidationCode
		canary string
	}{
		{
			name:   "invalid utf8",
			source: append([]byte(validCaseTOML), 0xff, 0xfe),
			code:   authorization.CodeSourceInvalid,
		},
		{
			name:   "invalid toml syntax",
			source: []byte("version = [unclosed-canary-token"),
			code:   authorization.CodeSourceInvalid,
			canary: "unclosed-canary-token",
		},
		{
			name:   "wrong version integer",
			source: []byte(strings.Replace(validCaseTOML, "version = 1", "version = 2", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "non-one float version",
			source: []byte(strings.Replace(validCaseTOML, "version = 1", "version = 1.5", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "extra root key",
			source: []byte("extra_secret_key = \"canary\"\n" + validCaseTOML),
			code:   authorization.CodeSchemaInvalid,
			canary: "extra_secret_key",
		},
		{
			name:   "missing root key",
			source: []byte(strings.Replace(validCaseTOML, "environment_class = \"ci-isolated\"\n", "", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "wrong type",
			source: []byte(strings.Replace(validCaseTOML, `type = "authorization.access"`, `type = "sqli.boolean"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "sqli.boolean",
		},
		{
			name:   "unknown category",
			source: []byte(strings.Replace(validCaseTOML, `category = "tenant_isolation"`, `category = "secret_category_canary"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "secret_category_canary",
		},
		{
			name:   "alias uppercase",
			source: []byte(strings.Replace(validCaseTOML, `id = "tenant-document-read"`, `id = "UppercaseCanary"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "UppercaseCanary",
		},
		{
			name:   "alias with dot",
			source: []byte(strings.Replace(validCaseTOML, `id = "tenant-document-read"`, `id = "contains.dot"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "contains.dot",
		},
		{
			name:   "alias with space",
			source: []byte(strings.Replace(validCaseTOML, `id = "tenant-document-read"`, `id = "contains space"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "contains space",
		},
		{
			name:   "alias empty",
			source: []byte(strings.Replace(validCaseTOML, `id = "tenant-document-read"`, `id = ""`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "alias exceeds 64 chars",
			source: []byte(strings.Replace(validCaseTOML, `id = "tenant-document-read"`, `id = "`+strings.Repeat("a", 65)+`"`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "duplicate identity id",
			source: []byte(strings.Replace(validCaseTOML, `id = "public-user"`, `id = "tenant-a-reader"`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "extra identity key",
			source: []byte(strings.Replace(validCaseTOML, `authentication = "required"`, "authentication = \"required\"\ntoken = \"secret-canary\"", 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "secret-canary",
		},
		{
			name:   "missing identity label",
			source: []byte(strings.Replace(validCaseTOML, "label = \"reader-a\"\n", "", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "empty identities array",
			source: []byte("version = 1\nid = \"empty-id\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\nidentities = []\noperations = []\n"),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "invalid authentication mode",
			source: []byte(strings.Replace(validCaseTOML, `authentication = "required"`, `authentication = "optional"`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "extra operation key",
			source: []byte(strings.Replace(validCaseTOML, `resource_id = "own-document"`, "resource_id = \"own-document\"\nextra_op = \"op-canary\"", 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "op-canary",
		},
		{
			name:   "missing operation resource_id",
			source: []byte(strings.Replace(validCaseTOML, "resource_id = \"own-document\"\n", "", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "invalid control enum",
			source: []byte(strings.Replace(validCaseTOML, `control = "positive"`, `control = "canary_control"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "canary_control",
		},
		{
			name:   "invalid expected enum",
			source: []byte(strings.Replace(validCaseTOML, `expected = "allow"`, `expected = "canary_expect"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "canary_expect",
		},
		{
			name:   "empty operations array",
			source: []byte("version = 1\nid = \"empty-ops\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\noperations = []\n[[identities]]\nid = \"u1\"\nlabel = \"u1\"\nauthentication = \"none\"\n"),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "duplicate operation id",
			source: []byte(strings.Replace(validCaseTOML, `id = "tenant-a-deny"`, `id = "tenant-a-control"`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "undeclared identity in operation",
			source: []byte(strings.Replace(validCaseTOML, `identity_id = "tenant-a-reader"`, `identity_id = "ghost-identity"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "ghost-identity",
		},
		{
			name:   "positive control with deny expectation",
			source: []byte(strings.Replace(validCaseTOML, "control = \"negative\"\nexpected = \"deny\"", "control = \"positive\"\nexpected = \"deny\"", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "non-GET method",
			source: []byte(strings.Replace(validCaseTOML, `method = "GET"`, `method = "POST"`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "extra request key",
			source: []byte(strings.Replace(validCaseTOML, `method = "GET"`, "method = \"GET\"\nbody = \"canary\"", 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "canary",
		},
		{
			name:   "origin mismatch",
			source: []byte(strings.Replace(validCaseTOML, `url = "https://placeholder.invalid/documents/own"`, `url = "https://other.invalid/documents/own"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "other.invalid",
		},
		{
			name:   "allowed origin with path",
			source: []byte(strings.Replace(validCaseTOML, `allowed_origin = "https://placeholder.invalid"`, `allowed_origin = "https://placeholder.invalid/sub"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "/sub",
		},
		{
			name:   "url with query string",
			source: []byte(strings.Replace(validCaseTOML, `url = "https://placeholder.invalid/documents/own"`, `url = "https://placeholder.invalid/documents/own?id=123"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "id=123",
		},
		{
			name:   "url with fragment",
			source: []byte(strings.Replace(validCaseTOML, `url = "https://placeholder.invalid/documents/own"`, `url = "https://placeholder.invalid/documents/own#frag-canary"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "frag-canary",
		},
		{
			name:   "url with userinfo",
			source: []byte(strings.Replace(validCaseTOML, `url = "https://placeholder.invalid/documents/own"`, `url = "https://alice:secret@placeholder.invalid/documents/own"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "alice:secret",
		},
		{
			name:   "port 0",
			source: []byte(strings.ReplaceAll(validCaseTOML, "https://placeholder.invalid", "https://placeholder.invalid:0")),
			code:   authorization.CodeOriginPortInvalid,
		},
		{
			name:   "port 65536",
			source: []byte(strings.ReplaceAll(validCaseTOML, "https://placeholder.invalid", "https://placeholder.invalid:65536")),
			code:   authorization.CodeOriginPortInvalid,
			canary: "65536",
		},
		{
			name:   "non-numeric port redacted",
			source: []byte(strings.ReplaceAll(validCaseTOML, "https://placeholder.invalid", "https://placeholder.invalid:not-a-port-canary")),
			code:   authorization.CodeSchemaInvalid,
			canary: "not-a-port-canary",
		},
		{
			name:   "plain path template",
			source: []byte(strings.Replace(validCaseTOML, "https://placeholder.invalid/documents/own", "https://placeholder.invalid/items/{id}/x", 1)),
			code:   authorization.CodePathTemplateUnsupported,
			canary: "{id}",
		},
		{
			name:   "encoded uppercase path template",
			source: []byte(strings.Replace(validCaseTOML, "https://placeholder.invalid/documents/own", "https://placeholder.invalid/%7Bid%7D", 1)),
			code:   authorization.CodePathTemplateUnsupported,
			canary: "%7Bid%7D",
		},
		{
			name:   "encoded lowercase path template with dot segment",
			source: []byte(strings.Replace(validCaseTOML, "https://placeholder.invalid/documents/own", "https://placeholder.invalid/%7bid%7d/../items", 1)),
			code:   authorization.CodePathTemplateUnsupported,
			canary: "%7bid%7d",
		},
		{
			name:   "dot dot segment",
			source: []byte(strings.Replace(validCaseTOML, "/documents/own", "/a/../b", 1)),
			code:   authorization.CodePathDotSegmentUnsupported,
			canary: "/a/../b",
		},
		{
			name:   "encoded dot dot segment",
			source: []byte(strings.Replace(validCaseTOML, "/documents/own", "/a/%2e%2e/b", 1)),
			code:   authorization.CodePathDotSegmentUnsupported,
			canary: "%2e%2e",
		},
		{
			name:   "mixed case encoded dot segment",
			source: []byte(strings.Replace(validCaseTOML, "/documents/own", "/a/%2E./b", 1)),
			code:   authorization.CodePathDotSegmentUnsupported,
			canary: "%2E.",
		},
		{
			name:   "single dot segment",
			source: []byte(strings.Replace(validCaseTOML, "/documents/own", "/a/./b", 1)),
			code:   authorization.CodePathDotSegmentUnsupported,
			canary: "/a/./b",
		},
		{
			name:   "path rewrite unescaped angle brackets",
			source: []byte(strings.Replace(validCaseTOML, "/documents/own", "/a/<b>", 1)),
			code:   authorization.CodeRequestTargetChanged,
			canary: "/a/<b>",
		},
		{
			name:   "empty request path",
			source: []byte(strings.Replace(validCaseTOML, `url = "https://placeholder.invalid/documents/own"`, `url = "https://placeholder.invalid"`, 1)),
			code:   authorization.CodeRequestTargetChanged,
		},
		{
			name:   "status code out of range low",
			source: []byte(strings.Replace(validCaseTOML, "status_codes = [200]", "status_codes = [99]", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "status code out of range high",
			source: []byte(strings.Replace(validCaseTOML, "status_codes = [200]", "status_codes = [600]", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "duplicate status code",
			source: []byte(strings.Replace(validCaseTOML, "status_codes = [403, 404]", "status_codes = [403, 403]", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "empty status codes",
			source: []byte(strings.Replace(validCaseTOML, "status_codes = [200]", "status_codes = []", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "invalid media type",
			source: []byte(strings.Replace(validCaseTOML, `media_type = "application/json"`, `media_type = "text/html"`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "text/html",
		},
		{
			name:   "pointers without media_type",
			source: []byte(strings.Replace(validCaseTOML, "media_type = \"application/json\"\nrequired_json_pointers = [\"/document\"]", "required_json_pointers = [\"/document\"]", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "invalid json pointer missing leading slash",
			source: []byte(strings.Replace(validCaseTOML, `required_json_pointers = ["/document"]`, `required_json_pointers = ["document"]`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "document",
		},
		{
			name:   "invalid json pointer bad escape",
			source: []byte(strings.Replace(validCaseTOML, `required_json_pointers = ["/document"]`, `required_json_pointers = ["/bad~2escape"]`, 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "bad~2escape",
		},
		{
			name:   "invalid json pointer trailing tilde",
			source: []byte(strings.Replace(validCaseTOML, `required_json_pointers = ["/document"]`, `required_json_pointers = ["/trailing~"]`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "json pointer exceeds 512 chars",
			source: []byte(strings.Replace(validCaseTOML, `required_json_pointers = ["/document"]`, `required_json_pointers = ["/`+strings.Repeat("a", 512)+`"]`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "duplicate required json pointers",
			source: []byte(strings.Replace(validCaseTOML, `required_json_pointers = ["/document"]`, `required_json_pointers = ["/document", "/document"]`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "duplicate forbidden json pointers",
			source: []byte(strings.Replace(validCaseTOML, `forbidden_json_pointers = ["/document"]`, `forbidden_json_pointers = ["/document", "/document"]`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "overlapping required and forbidden json pointers",
			source: []byte(strings.Replace(validCaseTOML, "required_json_pointers = [\"/document\"]\nforbidden_json_pointers = []", "required_json_pointers = [\"/document\"]\nforbidden_json_pointers = [\"/document\"]", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "non-boolean allow_empty_body",
			source: []byte(strings.Replace(validCaseTOML, "allow_empty_body = false", `allow_empty_body = "false"`, 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "missing request allowed_origin",
			source: []byte(strings.Replace(validCaseTOML, "allowed_origin = \"https://placeholder.invalid\"\n", "", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "missing assertion allow_empty_body",
			source: []byte(strings.Replace(validCaseTOML, "allow_empty_body = false\n", "", 1)),
			code:   authorization.CodeSchemaInvalid,
		},
		{
			name:   "extra assertion key",
			source: []byte(strings.Replace(validCaseTOML, "allow_empty_body = false", "allow_empty_body = false\nextra_assert = true", 1)),
			code:   authorization.CodeSchemaInvalid,
			canary: "extra_assert",
		},
		{
			name:   "deny with 2xx status code",
			source: []byte(strings.Replace(validCaseTOML, "status_codes = [403, 404]", "status_codes = [200]", 1)),
			code:   authorization.CodeDenySuccessStatusUnsupported,
		},
		{
			name:   "deny without forbidden pointer or allow_empty_body",
			source: []byte(strings.Replace(validCaseTOML, `forbidden_json_pointers = ["/document"]`, `forbidden_json_pointers = []`, 1)),
			code:   authorization.CodeDenyBodyAssertionRequired,
		},
		{
			name: "missing positive control for second origin",
			source: []byte(strings.Replace(
				strings.Replace(validCaseTOML, "https://placeholder.invalid/documents/other", "https://second.invalid/documents/other", 1),
				"allowed_origin = \"https://placeholder.invalid\"\n[operations.assertions]\nstatus_codes = [403, 404]",
				"allowed_origin = \"https://second.invalid\"\n[operations.assertions]\nstatus_codes = [403, 404]",
				1,
			)),
			code:   authorization.CodePositiveControlRequired,
			canary: "second.invalid",
		},
		{
			name:   "missing positive control for unauthenticated identity",
			source: []byte(validCaseTOML[:strings.LastIndex(validCaseTOML, "[[operations]]")]),
			code:   authorization.CodePositiveControlRequired,
		},
		{
			name: "unused declared identity",
			source: []byte(strings.Replace(
				validCaseTOML,
				"[[operations]]",
				"[[identities]]\nid = \"unused-user\"\nlabel = \"unused\"\nauthentication = \"required\"\n\n[[operations]]",
				1,
			)),
			code:   authorization.CodePositiveControlRequired,
			canary: "unused-user",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := authorization.Parse(tc.source)
			assertCode(t, err, tc.code, tc.canary)
		})
	}
}

func TestParseCollectionMaxBounds(t *testing.T) {
	// 33 identities (> 32)
	var b strings.Builder
	b.WriteString("version = 1\nid = \"bounds\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\n")
	for i := range 33 {
		fmt.Fprintf(&b, "[[identities]]\nid = \"u%d\"\nlabel = \"u%d\"\nauthentication = \"none\"\n", i, i)
	}
	b.WriteString("[[operations]]\nid = \"op0\"\nidentity_id = \"u0\"\nresource_id = \"r0\"\ncontrol = \"positive\"\nexpected = \"allow\"\n")
	b.WriteString("[operations.request]\nmethod = \"GET\"\nurl = \"https://placeholder.invalid/r0\"\nallowed_origin = \"https://placeholder.invalid\"\n")
	b.WriteString("[operations.assertions]\nstatus_codes = [200]\nrequired_json_pointers = []\nforbidden_json_pointers = []\nallow_empty_body = true\n")
	_, err := authorization.Parse([]byte(b.String()))
	assertCode(t, err, authorization.CodeSchemaInvalid, "")

	// 129 operations (> 128)
	var opsBuilder strings.Builder
	opsBuilder.WriteString("version = 1\nid = \"bounds-ops\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\n")
	opsBuilder.WriteString("[[identities]]\nid = \"u0\"\nlabel = \"u0\"\nauthentication = \"none\"\n")
	for i := range 129 {
		fmt.Fprintf(&opsBuilder, "[[operations]]\nid = \"op%d\"\nidentity_id = \"u0\"\nresource_id = \"r%d\"\ncontrol = \"positive\"\nexpected = \"allow\"\n", i, i)
		opsBuilder.WriteString("[operations.request]\nmethod = \"GET\"\nurl = \"https://placeholder.invalid/r\"\nallowed_origin = \"https://placeholder.invalid\"\n")
		opsBuilder.WriteString("[operations.assertions]\nstatus_codes = [200]\nrequired_json_pointers = []\nforbidden_json_pointers = []\nallow_empty_body = true\n")
	}
	_, err = authorization.Parse([]byte(opsBuilder.String()))
	assertCode(t, err, authorization.CodeSchemaInvalid, "")

	// 17 status codes (> 16)
	codes17 := "status_codes = [200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216]"
	_, err = authorization.Parse([]byte(strings.Replace(validCaseTOML, "status_codes = [200]", codes17, 1)))
	assertCode(t, err, authorization.CodeSchemaInvalid, "")

	// 33 required pointers (> 32)
	ptrs := make([]string, 33)
	for i := range ptrs {
		ptrs[i] = fmt.Sprintf(`"/p%d"`, i)
	}
	_, err = authorization.Parse([]byte(strings.Replace(validCaseTOML, `required_json_pointers = ["/document"]`, "required_json_pointers = ["+strings.Join(ptrs, ",")+"]", 1)))
	assertCode(t, err, authorization.CodeSchemaInvalid, "")

	// 33 forbidden pointers (> 32)
	_, err = authorization.Parse([]byte(strings.Replace(validCaseTOML, `forbidden_json_pointers = ["/document"]`, "forbidden_json_pointers = ["+strings.Join(ptrs, ",")+"]", 1)))
	assertCode(t, err, authorization.CodeSchemaInvalid, "")
}

func assertCode(t *testing.T, err error, want authorization.ValidationCode, canary string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	got, ok := authorization.CodeOf(err)
	if !ok {
		t.Fatalf("error %q has no ValidationCode", err)
	}
	if got != want {
		t.Fatalf("code = %q; want %q (err: %v)", got, want, err)
	}
	if errors.Unwrap(err) != nil {
		t.Fatalf("validation error must not wrap underlying errors: %v", errors.Unwrap(err))
	}
	if canary != "" && strings.Contains(err.Error(), canary) {
		t.Fatalf("diagnostic leaked canary %q: %s", canary, err.Error())
	}
}

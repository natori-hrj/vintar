package acceptance

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
	"github.com/pelletier/go-toml/v2"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	authorizationCaseSchema   = "authorization-case-v1.schema.json"
	authorizationPolicySchema = "authorization-execution-policy-v1.schema.json"
	authorizationPolicyID     = "https://vintar.dev/schemas/authorization-execution-policy-v1.schema.json"
)

const authorizationCaseFixture = `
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

func TestAuthorizationCaseV1SchemaConformance(t *testing.T) {
	root := repoRoot(t)
	schemas := compilePublishedSchemas(t, root, authorizationCaseSchema)
	schema := schemas[authorizationCaseSchema]

	decodeTOMLAsJSON := func(t *testing.T, src string) any {
		t.Helper()
		var raw map[string]any
		if err := toml.Unmarshal([]byte(src), &raw); err != nil {
			t.Fatalf("toml.Unmarshal: %v", err)
		}
		encoded, err := json.Marshal(raw)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		return decodeSchemaJSON(t, "authorization-case-v1", encoded)
	}

	// Valid fixture must satisfy both the published JSON Schema and authorization.Parse.
	validDoc := decodeTOMLAsJSON(t, authorizationCaseFixture)
	if err := schema.Validate(validDoc); err != nil {
		t.Fatalf("valid fixture failed published schema: %v", err)
	}
	if _, err := authorization.Parse([]byte(authorizationCaseFixture)); err != nil {
		t.Fatalf("valid fixture failed authorization.Parse: %v", err)
	}

	// Exact 2048-char request.url must be accepted by both the published schema and authorization.Parse.
	const originPrefix = "https://placeholder.invalid/"
	url2048 := originPrefix + strings.Repeat("a", 2048-len(originPrefix))
	url2049 := originPrefix + strings.Repeat("a", 2049-len(originPrefix))
	atURLLimit := strings.Replace(authorizationCaseFixture, "https://placeholder.invalid/documents/own", url2048, 1)
	if err := schema.Validate(decodeTOMLAsJSON(t, atURLLimit)); err != nil {
		t.Fatalf("2048-char request.url failed published schema: %v", err)
	}
	if _, err := authorization.Parse([]byte(atURLLimit)); err != nil {
		t.Fatalf("2048-char request.url failed authorization.Parse: %v", err)
	}

	// Float version = 1.0, float status_codes = [200.0], and Unicode IDN hosts must be accepted by both the published schema and authorization.Parse.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"float-version-1.0", strings.Replace(authorizationCaseFixture, "version = 1", "version = 1.0", 1)},
		{"float-status-code-200.0", strings.Replace(authorizationCaseFixture, "status_codes = [200]", "status_codes = [200.0]", 1)},
		{"unicode-idn-host", strings.ReplaceAll(authorizationCaseFixture, "placeholder.invalid", "bücher.invalid")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := schema.Validate(decodeTOMLAsJSON(t, tc.src)); err != nil {
				t.Fatalf("%s failed published schema: %v", tc.name, err)
			}
			parsed, err := authorization.Parse([]byte(tc.src))
			if err != nil {
				t.Fatalf("%s failed authorization.Parse: %v", tc.name, err)
			}
			if tc.name == "float-status-code-200.0" {
				base, err := authorization.Parse([]byte(authorizationCaseFixture))
				if err != nil {
					t.Fatalf("Parse base: %v", err)
				}
				if parsed.SHA256() == base.SHA256() {
					t.Fatalf("status_codes=[200.0] digest must preserve float representation distinct from [200]")
				}
			}
		})
	}

	// Build oversized-collection mutations for schema conformance.
	var tooManyIdentities strings.Builder
	tooManyIdentities.WriteString("version = 1\nid = \"too-many-ids\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\n")
	for i := range 33 {
		fmt.Fprintf(&tooManyIdentities, "[[identities]]\nid = \"u%d\"\nlabel = \"u%d\"\nauthentication = \"none\"\n", i, i)
	}
	tooManyIdentities.WriteString("[[operations]]\nid = \"op0\"\nidentity_id = \"u0\"\nresource_id = \"r0\"\ncontrol = \"positive\"\nexpected = \"allow\"\n")
	tooManyIdentities.WriteString("[operations.request]\nmethod = \"GET\"\nurl = \"https://placeholder.invalid/r0\"\nallowed_origin = \"https://placeholder.invalid\"\n")
	tooManyIdentities.WriteString("[operations.assertions]\nstatus_codes = [200]\nrequired_json_pointers = []\nforbidden_json_pointers = []\nallow_empty_body = true\n")

	var tooManyOperations strings.Builder
	tooManyOperations.WriteString("version = 1\nid = \"too-many-ops\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\n")
	tooManyOperations.WriteString("[[identities]]\nid = \"u0\"\nlabel = \"u0\"\nauthentication = \"none\"\n")
	for i := range 129 {
		fmt.Fprintf(&tooManyOperations, "[[operations]]\nid = \"op%d\"\nidentity_id = \"u0\"\nresource_id = \"r%d\"\ncontrol = \"positive\"\nexpected = \"allow\"\n", i, i)
		tooManyOperations.WriteString("[operations.request]\nmethod = \"GET\"\nurl = \"https://placeholder.invalid/r\"\nallowed_origin = \"https://placeholder.invalid\"\n")
		tooManyOperations.WriteString("[operations.assertions]\nstatus_codes = [200]\nrequired_json_pointers = []\nforbidden_json_pointers = []\nallow_empty_body = true\n")
	}

	// Closed-schema mutations must be rejected by both the published schema and authorization.Parse.
	mutations := []struct {
		name string
		src  string
	}{
		{"extra-root-property", "extra = true\n" + authorizationCaseFixture},
		{"extra-identity-property", strings.Replace(authorizationCaseFixture, `authentication = "required"`, "authentication = \"required\"\nextra = true", 1)},
		{"extra-operation-property", strings.Replace(authorizationCaseFixture, `resource_id = "own-document"`, "resource_id = \"own-document\"\nextra = true", 1)},
		{"extra-request-property", strings.Replace(authorizationCaseFixture, `method = "GET"`, "method = \"GET\"\nextra = true", 1)},
		{"extra-assertions-property", strings.Replace(authorizationCaseFixture, "allow_empty_body = false", "allow_empty_body = false\nextra = true", 1)},
		{"wrong-version", strings.Replace(authorizationCaseFixture, "version = 1", "version = 2", 1)},
		{"wrong-type", strings.Replace(authorizationCaseFixture, `type = "authorization.access"`, `type = "sqli.boolean"`, 1)},
		{"unknown-category", strings.Replace(authorizationCaseFixture, `category = "tenant_isolation"`, `category = "unknown"`, 1)},
		{"invalid-alias", strings.Replace(authorizationCaseFixture, `id = "tenant-document-read"`, `id = "Bad.Alias"`, 1)},
		{"invalid-authentication", strings.Replace(authorizationCaseFixture, `authentication = "required"`, `authentication = "optional"`, 1)},
		{"invalid-control", strings.Replace(authorizationCaseFixture, `control = "positive"`, `control = "neutral"`, 1)},
		{"invalid-expected", strings.Replace(authorizationCaseFixture, `expected = "allow"`, `expected = "maybe"`, 1)},
		{"non-get-method", strings.Replace(authorizationCaseFixture, `method = "GET"`, `method = "POST"`, 1)},
		{"invalid-pointer", strings.Replace(authorizationCaseFixture, `required_json_pointers = ["/document"]`, `required_json_pointers = ["no-slash"]`, 1)},
		{"duplicate-required-pointers", strings.Replace(authorizationCaseFixture, `required_json_pointers = ["/document"]`, `required_json_pointers = ["/document", "/document"]`, 1)},
		{"duplicate-forbidden-pointers", strings.Replace(authorizationCaseFixture, `forbidden_json_pointers = ["/document"]`, `forbidden_json_pointers = ["/document", "/document"]`, 1)},
		{"invalid-status-code", strings.Replace(authorizationCaseFixture, "status_codes = [200]", "status_codes = [99]", 1)},
		{"duplicate-status-codes", strings.Replace(authorizationCaseFixture, "status_codes = [403, 404]", "status_codes = [403, 403]", 1)},
		{"invalid-media-type", strings.Replace(authorizationCaseFixture, `media_type = "application/json"`, `media_type = "text/plain"`, 1)},
		{"missing-assertions-key", strings.Replace(authorizationCaseFixture, "allow_empty_body = false\n", "", 1)},
		{"empty-identities", "version = 1\nid = \"empty-id\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\nidentities = []\noperations = []\n"},
		{"empty-operations", "version = 1\nid = \"empty-ops\"\ntype = \"authorization.access\"\ncategory = \"idor\"\nenvironment_class = \"ci\"\noperations = []\n[[identities]]\nid = \"u1\"\nlabel = \"u1\"\nauthentication = \"none\"\n"},
		{"url-exceeds-2048-chars", strings.Replace(authorizationCaseFixture, "https://placeholder.invalid/documents/own", url2049, 1)},
		{"too-many-identities", tooManyIdentities.String()},
		{"too-many-operations", tooManyOperations.String()},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			doc := decodeTOMLAsJSON(t, tc.src)
			if err := schema.Validate(doc); err == nil {
				t.Fatalf("published schema unexpectedly accepted %s", tc.name)
			}
			if _, err := authorization.Parse([]byte(tc.src)); err == nil {
				t.Fatalf("authorization.Parse unexpectedly accepted %s", tc.name)
			}
		})
	}
}

func TestAuthorizationExecutionPolicyV1SchemaConformance(t *testing.T) {
	root := repoRoot(t)
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(offlineLoader{})
	schemaPath := "schemas/" + authorizationPolicySchema
	schemaDoc := decodeSchemaJSON(t, schemaPath, readFixture(t, root, schemaPath))
	if err := compiler.AddResource(authorizationPolicyID, schemaDoc); err != nil {
		t.Fatalf("register %s: %v", schemaPath, err)
	}
	schema, err := compiler.Compile(authorizationPolicyID)
	if err != nil {
		t.Fatalf("compile %s: %v", schemaPath, err)
	}

	validPolicy := fmt.Sprintf(`{
		"schema_version": 1,
		"policy_type": "authorization_execution",
		"identities": [
			{
				"identity_id": "tenant-a-reader",
				"authentication": "required",
				"credential_kind": "bearer",
				"env_var": "VINTAR_AUTHZ_TOKEN",
				"header_name": "Authorization",
				"expires_at": "2026-12-03T13:00:00Z"
			},
			{
				"identity_id": "public-user",
				"authentication": "none"
			}
		],
		"approvals": [
			{
				"case_id": "tenant-document-read",
				"case_sha256": "%s",
				"origin": "http://127.0.0.1:8080",
				"environment_class": "ci-isolated",
				"operations": [
					{
						"operation_id": "tenant-a-control",
						"identity_id": "tenant-a-reader",
						"method": "GET",
						"path": "/documents/own",
						"expected": "allow"
					},
					{
						"operation_id": "tenant-a-deny",
						"identity_id": "tenant-a-reader",
						"method": "GET",
						"path": "/documents/other",
						"expected": "deny"
					},
					{
						"operation_id": "public-control",
						"identity_id": "public-user",
						"method": "GET",
						"path": "/health",
						"expected": "allow"
					}
				]
			}
		],
		"limits": {
			"max_requests": 10,
			"max_requests_per_second": 2.0,
			"max_timeout_seconds": 5.0,
			"max_response_size": 65536
		}
	}`, strings.Repeat("a", 64))

	if err := schema.Validate(decodeSchemaJSON(t, "valid-authz-policy", []byte(validPolicy))); err != nil {
		t.Fatalf("valid policy failed published schema: %v", err)
	}
	if _, err := execution.ParseAuthorizationPolicy([]byte(validPolicy)); err != nil {
		t.Fatalf("valid policy failed ParseAuthorizationPolicy: %v", err)
	}

	mutations := []struct {
		name string
		src  string
	}{
		{"wrong-policy-type", strings.Replace(validPolicy, `"authorization_execution"`, `"post_json_execution"`, 1)},
		{"wrong-schema-version", strings.Replace(validPolicy, `"schema_version": 1`, `"schema_version": 2`, 1)},
		{"extra-root-field", strings.Replace(validPolicy, `"schema_version": 1,`, `"schema_version": 1, "extra": true,`, 1)},
		{"none-identity-with-env-var", strings.Replace(validPolicy, `"authentication": "none"`, `"authentication": "none", "env_var": "X"`, 1)},
		{"invalid-credential-kind", strings.Replace(validPolicy, `"bearer"`, `"cookie"`, 1)},
		{"non-utc-expiry", strings.Replace(validPolicy, `"2026-12-03T13:00:00Z"`, `"2026-12-03T13:00:00+09:00"`, 1)},
		{"non-get-method", strings.Replace(validPolicy, `"GET"`, `"POST"`, 1)},
		{"invalid-expected", strings.Replace(validPolicy, `"allow"`, `"maybe"`, 1)},
		{"max-requests-over-256", strings.Replace(validPolicy, `"max_requests": 10`, `"max_requests": 257`, 1)},
		{"max-response-size-over-1m", strings.Replace(validPolicy, `"max_response_size": 65536`, `"max_response_size": 1048577`, 1)},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			if err := schema.Validate(decodeSchemaJSON(t, tc.name, []byte(tc.src))); err == nil {
				t.Fatalf("published policy schema unexpectedly accepted %s", tc.name)
			}
			if _, err := execution.ParseAuthorizationPolicy([]byte(tc.src)); err == nil {
				t.Fatalf("ParseAuthorizationPolicy unexpectedly accepted %s", tc.name)
			}
		})
	}
}

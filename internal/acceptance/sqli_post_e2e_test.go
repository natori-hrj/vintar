package acceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/internal/strictjson"
	"github.com/pelletier/go-toml/v2"
)

const (
	postE2ESyntheticCredential = "synthetic-post-e2e-token-61904"
	postE2ERequestBodyMarker   = "REQUEST_BODY_SECRET_MARKER_884"
)

type postE2EGeneratedSet struct {
	cwd                       string
	outputDir                 string
	operationDefinitionSHA256 string
	baselineBodySHA256        string
	casesByTy                 map[string]struct {
		id   string
		file string
	}
	allCaseIDs []string
}

func generatePostE2ECasesViaCLI(t *testing.T, root, binary, targetOrigin, expectedVerdict string) postE2EGeneratedSet {
	t.Helper()
	schemas := publishedSchemas(t, root)
	cwd := t.TempDir()

	spec := []byte(`{
		"openapi": "3.1.0",
		"info": {"title": "POST JSON E2E", "version": "1"},
		"paths": {
			"/items/search": {
				"post": {
					"requestBody": {
						"required": true,
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"properties": {
										"filter": {
											"type": "object",
											"properties": {
												"query": {"type": "string"},
												"limit": {"type": "integer"},
												"ratio": {"type": "number"},
												"active": {"type": "boolean"},
												"cursor": {"type": "null"}
											}
										},
										"marker": {"type": "string"},
										"tags": {
											"type": "array",
											"items": {"type": "string"}
										}
									}
								}
							}
						}
					},
					"responses": {"200": {"description": "OK"}}
				}
			}
		}
	}`)
	writeOfflineFixture(t, cwd, "openapi.json", spec)

	// Step 1: inventory-post-json using only the public CLI.
	invRun := runProduct(t, binary, cwd, "inventory-post-json", "--spec", "openapi.json", "--output", "post-inventory.json")
	if invRun.code != 0 || invRun.stderr != "" {
		t.Fatalf("inventory-post-json failed: %+v", invRun)
	}
	invBytes := readFixture(t, cwd, "post-inventory.json")
	if err := schemas[inventoryV2].Validate(decodeSchemaJSON(t, "post-inventory.json", invBytes)); err != nil {
		t.Fatalf("post inventory failed schema validation: %v", err)
	}

	var inv struct {
		Operations []struct {
			Fields []struct {
				Pointer    string `json:"json_pointer"`
				Schema     string `json:"schema_pointer"`
				Definition string `json:"schema_definition_pointer"`
			} `json:"fields"`
			Candidates []struct {
				ID     string `json:"candidate_id"`
				Digest string `json:"operation_definition_sha256"`
			} `json:"review_candidates"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(invBytes, &inv); err != nil {
		t.Fatalf("decode post inventory: %v", err)
	}
	if len(inv.Operations) != 1 {
		t.Fatalf("expected 1 POST operation, got %d", len(inv.Operations))
	}

	var schemaPtr, defPtr string
	for _, f := range inv.Operations[0].Fields {
		if f.Pointer == "/filter/query" {
			schemaPtr = f.Schema
			defPtr = f.Definition
			break
		}
	}
	if schemaPtr == "" {
		t.Fatalf("field /filter/query not found in inventory")
	}

	// Build baseline JSON body containing nested objects, arrays, int, float, bool, null, and a request marker.
	baselineJSON := fmt.Sprintf(`{"filter":{"query":"sample","limit":10,"ratio":1.5,"active":true,"cursor":null},"marker":%q,"tags":["alpha","beta"]}`, postE2ERequestBodyMarker)
	parsedBaseline, err := strictjson.Parse([]byte(baselineJSON))
	if err != nil {
		t.Fatalf("parse baseline: %v", err)
	}
	var canonBuf bytes.Buffer
	if err := strictjson.NewEncoder(&canonBuf, nil).Value(parsedBaseline); err != nil {
		t.Fatalf("canonicalize baseline: %v", err)
	}
	bodySum := sha256.Sum256(canonBuf.Bytes())
	baselineBodySHA256 := fmt.Sprintf("%x", bodySum)

	// Locate the exact candidate matching /filter/query by trying review-post-json or matching the candidate digest.
	// Every candidate in this single-operation spec shares the same operation_definition_sha256; try each until
	// review-post-json accepts /filter/query for its candidate_id.
	var candidateID, opDigest string
	for _, cand := range inv.Operations[0].Candidates {
		answers := fmt.Sprintf(`{
			"version": 1,
			"candidate_id": %q,
			"identity_id": "reviewed-user",
			"operation_definition_sha256": %q,
			"schema_pointer": %q,
			"schema_definition_pointer": %q,
			"baseline": {"value": %s, "body_sha256": %q},
			"concrete_pointer": "/filter/query",
			"operation_approved": true,
			"side_effect": {"class": "no_side_effect", "confirmed": true},
			"environment": {"class": "isolated_test", "confirmed": true}
		}`, cand.ID, cand.Digest, schemaPtr, defPtr, baselineJSON, baselineBodySHA256)
		writeOfflineFixture(t, cwd, "post-answers.json", []byte(answers))
		revRun := runProduct(t, binary, cwd,
			"review-post-json",
			"--spec", "openapi.json",
			"--inventory", "post-inventory.json",
			"--answers", "post-answers.json",
			"--output", "post-review.json",
		)
		if revRun.code == 0 && revRun.stderr == "" {
			candidateID = cand.ID
			opDigest = cand.Digest
			break
		}
	}
	if candidateID == "" {
		t.Fatal("failed to review /filter/query candidate with review-post-json")
	}

	revBytes := readFixture(t, cwd, "post-review.json")
	if err := schemas[reviewV2].Validate(decodeSchemaJSON(t, "post-review.json", revBytes)); err != nil {
		t.Fatalf("post review failed schema validation: %v", err)
	}

	// Step 3: sqli generate --inventory ... targeting the loopback server.
	config := fmt.Sprintf(`config_version = 1
candidate_id = %q
identity_id = "reviewed-user"
environment_class = "isolated_test"
expected_verdict = %q
profile = "postgresql.string-quoted.v1"
checks = ["sqli.boolean", "sqli.error", "sqli.time"]

[target]
url = %q
allowed_origin = %q

[injection]
mode = "replace"

[review]
side_effect = "no_side_effect"
side_effect_confirmed = true
synthetic_non_secret_values_confirmed = true
`, candidateID, expectedVerdict, targetOrigin+"/items/search", targetOrigin)
	writeOfflineFixture(t, cwd, "post-config.toml", []byte(config))

	const outputDir = "cases/post-search"
	genRun := runProduct(t, binary, cwd,
		"sqli", "generate",
		"--spec", "openapi.json",
		"--inventory", "post-inventory.json",
		"--answers", "post-answers.json",
		"--review", "post-review.json",
		"--config", "post-config.toml",
		"--output-dir", outputDir,
	)
	if genRun.code != 0 || genRun.stderr != "" {
		t.Fatalf("sqli generate (POST JSON) failed: %+v", genRun)
	}

	var summary struct {
		CandidateID   string `json:"candidate_id"`
		CaseCount     int    `json:"case_count"`
		TotalRequests int64  `json:"total_requests"`
		Cases         []struct {
			ID   string `json:"id"`
			Type string `json:"type"`
			File string `json:"file"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(genRun.stdout), &summary); err != nil {
		t.Fatalf("decode sqli generate summary: %v\nstdout=%q", err, genRun.stdout)
	}
	if summary.CandidateID != candidateID || summary.CaseCount != 3 || summary.TotalRequests != 19 || len(summary.Cases) != 3 {
		t.Fatalf("unexpected POST generation summary: %+v", summary)
	}

	res := postE2EGeneratedSet{
		cwd:                       cwd,
		outputDir:                 outputDir,
		operationDefinitionSHA256: opDigest,
		baselineBodySHA256:        baselineBodySHA256,
		casesByTy:                 make(map[string]struct{ id, file string }, 3),
	}
	for _, c := range summary.Cases {
		content := readFixture(t, cwd, filepath.Join(outputDir, c.File))
		var docMap map[string]any
		if err := toml.Unmarshal(content, &docMap); err != nil {
			t.Fatalf("decode generated POST TOML %s: %v", c.File, err)
		}
		preserveTOMLFloatKinds(docMap)
		jsonBytes, err := json.Marshal(docMap)
		if err != nil {
			t.Fatalf("marshal generated POST case %s: %v", c.File, err)
		}
		if err := schemas[caseSchema].Validate(decodeSchemaJSON(t, c.File, jsonBytes)); err != nil {
			t.Fatalf("Case Schema v2 rejected generated POST case %s: %v", c.File, err)
		}
		res.casesByTy[c.Type] = struct{ id, file string }{id: c.ID, file: filepath.Join(outputDir, c.File)}
		res.allCaseIDs = append(res.allCaseIDs, c.ID)
	}
	return res
}

func buildPostRuntimePolicyByCasePath(t *testing.T, targetOrigin string, caseIDs []string, pathsByCase map[string]string, opDigest, bodyDigest string) string {
	t.Helper()
	approvals := make([]map[string]any, 0, len(caseIDs))
	for _, id := range caseIDs {
		approvals = append(approvals, map[string]any{
			"case_id":                     id,
			"identity_id":                 "reviewed-user",
			"credential_kind":             "api_key_header",
			"credential_env_var":          "VINTAR_POST_E2E_CREDENTIAL",
			"method":                      "POST",
			"path":                        pathsByCase[id],
			"origin":                      targetOrigin,
			"allowed_environment_classes": []string{"isolated_test"},
			"allowed_side_effect":         "no_side_effect",
			"operation_definition_sha256": opDigest,
			"baseline_body_sha256":        bodyDigest,
		})
	}
	doc := map[string]any{
		"schema_version": 1,
		"policy_type":    "post_json_execution",
		"identities": []map[string]any{
			{
				"identity_id":     "reviewed-user",
				"credential_kind": "api_key_header",
				"env_var":         "VINTAR_POST_E2E_CREDENTIAL",
				"header_name":     "X-Vintar-Post-Key",
			},
		},
		"approvals": approvals,
		"limits": map[string]any{
			"max_requests":               48,
			"max_requests_per_second":    10,
			"max_timeout_seconds":        5,
			"max_response_size":          65536,
			"max_time_execution_seconds": 60,
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal POST runtime policy: %v", err)
	}
	return string(raw)
}

func buildPostRuntimePolicy(t *testing.T, targetOrigin string, caseIDs []string, path, opDigest, bodyDigest string) string {
	t.Helper()
	pathsByCase := make(map[string]string, len(caseIDs))
	for _, id := range caseIDs {
		pathsByCase[id] = path
	}
	return buildPostRuntimePolicyByCasePath(t, targetOrigin, caseIDs, pathsByCase, opDigest, bodyDigest)
}

func assertPostBodyPreservesTypes(t *testing.T, body []byte) string {
	t.Helper()
	parsed, err := strictjson.Parse(body)
	if err != nil {
		t.Errorf("captured POST body is not strict JSON: %v (%q)", err, body)
		return ""
	}
	root, ok := parsed.(map[string]any)
	if !ok {
		t.Errorf("captured POST body is not a JSON object: %T", parsed)
		return ""
	}
	if root["marker"] != postE2ERequestBodyMarker {
		t.Errorf("non-target marker field changed: got %#v", root["marker"])
	}
	tags, ok := root["tags"].([]any)
	if !ok || len(tags) != 2 || tags[0] != "alpha" || tags[1] != "beta" {
		t.Errorf("non-target array field changed: got %#v", root["tags"])
	}
	filter, ok := root["filter"].(map[string]any)
	if !ok {
		t.Errorf("filter is not a JSON object: %#v", root["filter"])
		return ""
	}
	if filter["limit"] != json.Number("10") {
		t.Errorf("integer field limit changed type/value: got %T(%#v)", filter["limit"], filter["limit"])
	}
	if filter["ratio"] != float64(1.5) {
		t.Errorf("float field ratio changed type/value: got %T(%#v)", filter["ratio"], filter["ratio"])
	}
	if filter["active"] != true {
		t.Errorf("boolean field active changed type/value: got %T(%#v)", filter["active"], filter["active"])
	}
	if _, exists := filter["cursor"]; !exists || filter["cursor"] != nil {
		t.Errorf("null field cursor changed: exists=%v val=%#v", exists, filter["cursor"])
	}
	query, ok := filter["query"].(string)
	if !ok {
		t.Errorf("target field query is not a string: %T(%#v)", filter["query"], filter["query"])
		return ""
	}
	return query
}

func assertPostRedacted(t *testing.T, got invocation) {
	t.Helper()
	for _, forbidden := range []string{postE2ESyntheticCredential, postE2ERequestBodyMarker, e2eResponseBodyMarker} {
		if strings.Contains(got.stdout, forbidden) || strings.Contains(got.stderr, forbidden) {
			t.Fatalf("secret or body marker %q leaked into output: stdout=%q stderr=%q", forbidden, got.stdout, got.stderr)
		}
	}
}

func TestSQLIPostJSONEndToEnd(t *testing.T) {
	root := repoRoot(t)
	binary := productBinary(t, root)

	var proxyHits atomic.Int64
	proxyTrap := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	t.Cleanup(func() {
		if hits := proxyHits.Load(); hits != 0 {
			t.Errorf("proxy trap received %d unexpected requests", hits)
		}
	})

	baseEnv := func(targetOrigin, policy string) []string {
		return []string{
			"VINTAR_TARGET_ORIGIN=" + targetOrigin,
			"VINTAR_RUNTIME_POLICY_JSON=" + policy,
			"VINTAR_POST_E2E_CREDENTIAL=" + postE2ESyntheticCredential,
			"HTTP_PROXY=" + proxyTrap.URL,
			"HTTPS_PROXY=" + proxyTrap.URL,
			"ALL_PROXY=" + proxyTrap.URL,
		}
	}

	// 1. Full batch not-detected E2E: proves non-target fields & JSON types are preserved across all 19 requests.
	t.Run("full-batch-not-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method != http.MethodPost || r.URL.Path != "/items/search" ||
				r.Header.Get("Content-Type") != "application/json" ||
				r.Header.Get("X-Vintar-Post-Key") != postE2ESyntheticCredential {
				t.Errorf("unexpected POST request: %s %s ct=%q key=%q", r.Method, r.URL.Path, r.Header.Get("Content-Type"), r.Header.Get("X-Vintar-Post-Key"))
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read POST body: %v", err)
				return
			}
			assertPostBodyPreservesTypes(t, body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("patched-post-response " + e2eResponseBodyMarker))
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "not_detected")
		policy := buildPostRuntimePolicy(t, server.URL, gen.allCaseIDs, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 45*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized", "--rps", "10",
		)
		assertPostRedacted(t, got)
		if got.code != 0 || got.stderr != "" || requests.Load() != 19 {
			t.Fatalf("POST full batch: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "pass" || !rep.Complete || rep.ExitCode != 0 || rep.Counts.Pass != 3 || rep.RequestsUsed != 19 {
			t.Fatalf("unexpected POST batch report: %+v", rep)
		}
	})

	// 2. Boolean signal detected E2E.
	t.Run("boolean-signal-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			body, _ := io.ReadAll(r.Body)
			query := assertPostBodyPreservesTypes(t, body)
			w.WriteHeader(http.StatusOK)
			if strings.Contains(query, "1=2") {
				_, _ = w.Write([]byte("[] " + e2eResponseBodyMarker))
				return
			}
			_, _ = w.Write([]byte(`[{"id":1}] ` + e2eResponseBodyMarker))
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "not_detected")
		boolCase := gen.casesByTy["sqli.boolean"]
		policy := buildPostRuntimePolicy(t, server.URL, []string{boolCase.id}, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", boolCase.file, "--authorized", "--rps", "10",
		)
		assertPostRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 6 {
			t.Fatalf("POST boolean signal: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Outcomes[0].ActualReasonCode != "boolean_candidate" {
			t.Fatalf("unexpected POST boolean report: %+v", rep)
		}
	})

	// 3. Error signal detected E2E.
	t.Run("error-signal-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			body, _ := io.ReadAll(r.Body)
			query := assertPostBodyPreservesTypes(t, body)
			if strings.Contains(query, "'") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`org.postgresql.util.PSQLException: ERROR: syntax error at or near "'" ` + e2eResponseBodyMarker))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok " + e2eResponseBodyMarker))
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "not_detected")
		errCase := gen.casesByTy["sqli.error"]
		policy := buildPostRuntimePolicy(t, server.URL, []string{errCase.id}, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", errCase.file, "--authorized", "--rps", "10",
		)
		assertPostRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 4 {
			t.Fatalf("POST error signal: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Outcomes[0].ActualReasonCode != "dbms_error_disclosed" {
			t.Fatalf("unexpected POST error report: %+v", rep)
		}
	})

	// 4. Time signal detected E2E.
	t.Run("time-signal-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			body, _ := io.ReadAll(r.Body)
			query := assertPostBodyPreservesTypes(t, body)
			if strings.Contains(query, "pg_sleep(0.5)") {
				time.Sleep(550 * time.Millisecond)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok " + e2eResponseBodyMarker))
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "not_detected")
		timeCase := gen.casesByTy["sqli.time"]
		policy := buildPostRuntimePolicy(t, server.URL, []string{timeCase.id}, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", timeCase.file, "--authorized", "--rps", "10",
		)
		assertPostRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 9 {
			t.Fatalf("POST time signal: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Outcomes[0].ActualReasonCode != "timing_pattern_matched" {
			t.Fatalf("unexpected POST time report: %+v", rep)
		}
	})

	// 5. Expectation mismatch E2E (exit 1).
	t.Run("expectation-mismatch-exit-1", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			body, _ := io.ReadAll(r.Body)
			assertPostBodyPreservesTypes(t, body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("patched " + e2eResponseBodyMarker))
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "vulnerable")
		errCase := gen.casesByTy["sqli.error"]
		policy := buildPostRuntimePolicy(t, server.URL, []string{errCase.id}, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", errCase.file, "--authorized", "--rps", "10",
		)
		assertPostRedacted(t, got)
		if got.code != 1 || got.stderr != "" || requests.Load() != 4 {
			t.Fatalf("POST expectation mismatch: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "fail" || rep.ExitCode != 1 || rep.Counts.Fail != 1 {
			t.Fatalf("unexpected POST fail report: %+v", rep)
		}
	})

	// 6. POST requests are never retried or redirected automatically.
	t.Run("no-retry-or-redirect", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		var redirectFollows atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.URL.Path == "/redirect-target" {
				redirectFollows.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Location", "/redirect-target")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("redirect " + e2eResponseBodyMarker))
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "not_detected")
		boolCase := gen.casesByTy["sqli.boolean"]
		policy := buildPostRuntimePolicy(t, server.URL, []string{boolCase.id}, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", boolCase.file, "--authorized", "--rps", "10",
		)
		assertPostRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 1 || redirectFollows.Load() != 0 {
			t.Fatalf("POST 302 caused retry or redirect: requests=%d redirects=%d result=%+v", requests.Load(), redirectFollows.Load(), got)
		}
		_ = parseAndValidateBatchReport(t, root, got.stdout)
	})

	// 6b. POST requests are never retried automatically on transport error (connection drop after receiving body).
	t.Run("no-retry-on-connection-drop", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read POST body before drop: %v", err)
				return
			}
			assertPostBodyPreservesTypes(t, body)
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("response writer does not support hijacking")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack connection: %v", err)
				return
			}
			_ = conn.Close()
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "not_detected")
		boolCase := gen.casesByTy["sqli.boolean"]
		policy := buildPostRuntimePolicy(t, server.URL, []string{boolCase.id}, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", boolCase.file, "--authorized", "--rps", "10",
		)
		assertPostRedacted(t, got)
		if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: operation: ") || requests.Load() != 1 {
			t.Fatalf("POST connection drop triggered retry or unexpected result: requests=%d result=%+v", requests.Load(), got)
		}
	})

	// 7. Preflight rejections (0 requests sent): later-case approval mismatch, non-loopback target, budget overflow.
	t.Run("preflight-rejections", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusOK)
		})

		gen := generatePostE2ECasesViaCLI(t, root, binary, server.URL, "not_detected")
		orderedIDs := append([]string(nil), gen.allCaseIDs...)
		slices.Sort(orderedIDs)
		partialPaths := make(map[string]string, len(orderedIDs))
		for _, id := range orderedIDs {
			partialPaths[id] = "/items/search"
		}
		partialPaths[orderedIDs[len(orderedIDs)-1]] = "/items/denied"
		mismatchPolicy := buildPostRuntimePolicyByCasePath(t, server.URL, orderedIDs, partialPaths, gen.operationDefinitionSHA256, gen.baselineBodySHA256)

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 15*time.Second, baseEnv(server.URL, mismatchPolicy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized",
		)
		assertPostRedacted(t, got)
		if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: operation: ") || requests.Load() != 0 {
			t.Fatalf("POST later-case approval mismatch not rejected before send: requests=%d result=%+v", requests.Load(), got)
		}

		validPolicy := buildPostRuntimePolicy(t, server.URL, orderedIDs, "/items/search", gen.operationDefinitionSHA256, gen.baselineBodySHA256)
		got = runProductWithEnvTimeout(t, binary, gen.cwd, 15*time.Second, baseEnv("https://example.invalid", validPolicy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized",
		)
		assertPostRedacted(t, got)
		if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "Error: input: target origin must be exact IPv4 or IPv6 loopback") || requests.Load() != 0 {
			t.Fatalf("POST non-loopback target not rejected with loopback diagnostic: requests=%d result=%+v", requests.Load(), got)
		}

		got = runProductWithEnvTimeout(t, binary, gen.cwd, 15*time.Second, baseEnv(server.URL, validPolicy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized", "--max-requests", "18",
		)
		assertPostRedacted(t, got)
		if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: ") || requests.Load() != 0 {
			t.Fatalf("POST budget overflow not rejected before send: requests=%d result=%+v", requests.Load(), got)
		}
	})
}

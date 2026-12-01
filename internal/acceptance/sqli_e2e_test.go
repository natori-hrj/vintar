package acceptance

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
)

const (
	e2eSyntheticCredential = "synthetic-e2e-token-94821"
	e2eResponseBodyMarker  = "RESPONSE_BODY_SECRET_MARKER_731"
)

type e2eBatchReport struct {
	SchemaVersion   int      `json:"schema_version"`
	ReportType      string   `json:"report_type"`
	Status          string   `json:"status"`
	Complete        bool     `json:"complete"`
	ExitCode        int      `json:"exit_code"`
	PlannedCaseIDs  []string `json:"planned_case_ids"`
	ExecutedCaseIDs []string `json:"executed_case_ids"`
	NotRunCaseIDs   []string `json:"not_run_case_ids"`
	PlannedCount    int      `json:"planned_count"`
	ExecutedCount   int      `json:"executed_count"`
	RequestsUsed    int64    `json:"requests_used"`
	Counts          struct {
		Pass         int `json:"pass"`
		Fail         int `json:"fail"`
		Inconclusive int `json:"inconclusive"`
		NotRun       int `json:"not_run"`
	} `json:"counts"`
	Outcomes []struct {
		CaseID           string `json:"case_id"`
		Status           string `json:"status"`
		ExpectedVerdict  string `json:"expected_verdict"`
		ActualVerdict    string `json:"actual_verdict"`
		ActualReasonCode string `json:"actual_reason_code"`
		RequestCount     int64  `json:"request_count"`
	} `json:"outcomes"`
}

type e2eGeneratedSet struct {
	cwd       string
	outputDir string
	casesByTy map[string]struct {
		id   string
		file string
	}
	allCaseIDs []string
}

func startLoopbackServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listener unavailable: %v", err)
	}
	server := httptest.NewUnstartedServer(handler)
	if server.Listener != nil {
		_ = server.Listener.Close()
	}
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func generateE2ECasesViaCLI(t *testing.T, root, binary, targetOrigin string) e2eGeneratedSet {
	t.Helper()
	return generateE2ECasesWithExpectedVerdict(t, root, binary, targetOrigin, "not_detected")
}

func generateE2ECasesWithExpectedVerdict(t *testing.T, root, binary, targetOrigin, expectedVerdict string) e2eGeneratedSet {
	t.Helper()
	schemas := publishedSchemas(t, root)
	cwd := t.TempDir()

	writeOfflineFixture(t, cwd, "openapi.json", readFixture(t, root, "tests/golden/generation/get-query/openapi.json"))
	answers := fmt.Sprintf(`{"version":1,"expected_verdict":%q,"parameters":{"q":{"value":"sample"},"tag":{"value":"café"}}}`, expectedVerdict)
	writeOfflineFixture(t, cwd, "answers.json", []byte(answers))

	// Step 1: discover inventory using only the public CLI.
	inv := runProduct(t, binary, cwd, "discover", "--spec", "openapi.json", "--output", "inventory.json")
	if inv.code != 0 || inv.stderr != "" {
		t.Fatalf("discover inventory failed: %+v", inv)
	}
	var inventory struct {
		Operations []struct {
			Inputs []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"inputs"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(readFixture(t, cwd, "inventory.json"), &inventory); err != nil {
		t.Fatalf("decode discovery inventory: %v", err)
	}
	var inputID string
	for _, op := range inventory.Operations {
		for _, item := range op.Inputs {
			if item.Name == "q" {
				inputID = item.ID
				break
			}
		}
	}
	if inputID == "" {
		t.Fatalf("parameter q not found in discovery inventory: %+v", inventory)
	}

	// Step 2: discover drafts for the selected input.
	writeOfflineFixture(t, cwd, "selection.toml", fmt.Appendf(nil, "version = 1\napproved = [%q]\n", inputID))
	drafts := runProduct(t, binary, cwd, "discover", "--spec", "openapi.json", "--selection", "selection.toml", "--drafts-dir", "drafts")
	if drafts.code != 0 || drafts.stderr != "" {
		t.Fatalf("discover drafts failed: %+v", drafts)
	}

	// Step 3: review-draft using only the public CLI.
	review := runProduct(t, binary, cwd,
		"review-draft",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--input-id", inputID,
		"--answers", "answers.json",
		"--output", "review.json",
	)
	if review.code != 0 || review.stderr != "" {
		t.Fatalf("review-draft failed: %+v", review)
	}

	// Step 4: sqli generate targeting the local loopback origin.
	config := fmt.Sprintf(`config_version = 1
input_id = %q
identity_id = "reviewed-user"
environment_class = "isolated_test"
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
`, inputID, targetOrigin+"/items", targetOrigin)
	writeOfflineFixture(t, cwd, "config.toml", []byte(config))

	const outputDir = "cases/items-q"
	gen := runProduct(t, binary, cwd,
		"sqli", "generate",
		"--spec", "openapi.json",
		"--draft", "drafts/drafts.json",
		"--answers", "answers.json",
		"--review", "review.json",
		"--config", "config.toml",
		"--output-dir", outputDir,
	)
	if gen.code != 0 || gen.stderr != "" {
		t.Fatalf("sqli generate failed: %+v", gen)
	}

	var summary struct {
		CaseCount     int   `json:"case_count"`
		TotalRequests int64 `json:"total_requests"`
		Cases         []struct {
			ID   string `json:"id"`
			Type string `json:"type"`
			File string `json:"file"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(gen.stdout), &summary); err != nil {
		t.Fatalf("decode sqli generate summary: %v\nstdout=%q", err, gen.stdout)
	}
	if summary.CaseCount != 3 || summary.TotalRequests != 19 || len(summary.Cases) != 3 {
		t.Fatalf("unexpected generation summary: %+v", summary)
	}

	result := e2eGeneratedSet{
		cwd:       cwd,
		outputDir: outputDir,
		casesByTy: make(map[string]struct{ id, file string }, 3),
	}
	for _, c := range summary.Cases {
		content := readFixture(t, cwd, filepath.Join(outputDir, c.File))
		var docMap map[string]any
		if err := toml.Unmarshal(content, &docMap); err != nil {
			t.Fatalf("decode generated TOML %s: %v", c.File, err)
		}
		preserveTOMLFloatKinds(docMap)
		jsonBytes, err := json.Marshal(docMap)
		if err != nil {
			t.Fatalf("marshal generated case %s: %v", c.File, err)
		}
		if err := schemas[caseSchema].Validate(decodeSchemaJSON(t, c.File, jsonBytes)); err != nil {
			t.Fatalf("Case Schema v2 rejected generated case %s: %v", c.File, err)
		}
		result.casesByTy[c.Type] = struct{ id, file string }{id: c.ID, file: filepath.Join(outputDir, c.File)}
		result.allCaseIDs = append(result.allCaseIDs, c.ID)
	}
	return result
}

func buildGetRuntimePolicy(t *testing.T, targetOrigin string, caseIDs []string, path string) string {
	t.Helper()
	pathsByCase := make(map[string]string, len(caseIDs))
	for _, id := range caseIDs {
		pathsByCase[id] = path
	}
	return buildGetRuntimePolicyByCasePath(t, targetOrigin, caseIDs, pathsByCase)
}

func buildGetRuntimePolicyByCasePath(t *testing.T, targetOrigin string, caseIDs []string, pathsByCase map[string]string) string {
	t.Helper()
	approvals := make([]map[string]any, 0, len(caseIDs))
	for _, id := range caseIDs {
		approvals = append(approvals, map[string]any{
			"case_id":                     id,
			"identity_id":                 "reviewed-user",
			"credential_kind":             "api_key_header",
			"credential_env_var":          "VINTAR_E2E_CREDENTIAL",
			"method":                      "GET",
			"path":                        pathsByCase[id],
			"origin":                      targetOrigin,
			"allowed_environment_classes": []string{"isolated_test"},
		})
	}
	doc := map[string]any{
		"schema_version": 1,
		"policy_type":    "post_json_execution",
		"identities": []map[string]any{
			{
				"identity_id":     "reviewed-user",
				"credential_kind": "api_key_header",
				"env_var":         "VINTAR_E2E_CREDENTIAL",
				"header_name":     "X-Vintar-Test-Key",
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
		t.Fatalf("marshal runtime policy: %v", err)
	}
	return string(raw)
}

func assertRedacted(t *testing.T, got invocation) {
	t.Helper()
	for _, forbidden := range []string{e2eSyntheticCredential, e2eResponseBodyMarker} {
		if strings.Contains(got.stdout, forbidden) || strings.Contains(got.stderr, forbidden) {
			t.Fatalf("secret or response body marker %q leaked into output: stdout=%q stderr=%q", forbidden, got.stdout, got.stderr)
		}
	}
}

func parseAndValidateBatchReport(t *testing.T, root, stdout string) e2eBatchReport {
	t.Helper()
	schemas := publishedSchemas(t, root)
	if err := schemas[batchSchema].Validate(decodeSchemaJSON(t, "batch report", []byte(stdout))); err != nil {
		t.Fatalf("batch report failed public schema validation: %v\nstdout=%s", err, stdout)
	}
	var rep e2eBatchReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("unmarshal batch report: %v\nstdout=%s", err, stdout)
	}
	return rep
}

func TestSQLIEndToEndOpenAPIToLoopback(t *testing.T) {
	root := repoRoot(t)
	binary := productBinary(t, root)

	// Proxy trap proves Vintar never routes loopback verification through proxy env vars.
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
			"VINTAR_E2E_CREDENTIAL=" + e2eSyntheticCredential,
			"HTTP_PROXY=" + proxyTrap.URL,
			"HTTPS_PROXY=" + proxyTrap.URL,
			"ALL_PROXY=" + proxyTrap.URL,
		}
	}

	// 1. Full batch not-detected E2E: discover -> review-draft -> sqli generate -> sqli verify (exit 0).
	t.Run("full-batch-not-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method != http.MethodGet || r.URL.Path != "/items" || r.Header.Get("X-Vintar-Test-Key") != e2eSyntheticCredential {
				t.Errorf("unexpected request: %s %s key=%q", r.Method, r.URL.Path, r.Header.Get("X-Vintar-Test-Key"))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("patched-item-list " + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		policy := buildGetRuntimePolicy(t, server.URL, gen.allCaseIDs, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 45*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 0 || got.stderr != "" {
			t.Fatalf("expected exit 0 and empty stderr, got: %+v", got)
		}
		if requests.Load() != 19 {
			t.Fatalf("expected exactly 19 requests (6 boolean + 4 error + 9 time), got %d", requests.Load())
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "pass" || !rep.Complete || rep.ExitCode != 0 ||
			rep.PlannedCount != 3 || rep.ExecutedCount != 3 || rep.RequestsUsed != 19 ||
			rep.Counts.Pass != 3 || rep.Counts.Fail != 0 || rep.Counts.Inconclusive != 0 || rep.Counts.NotRun != 0 {
			t.Fatalf("unexpected batch report summary: %+v", rep)
		}
		for _, out := range rep.Outcomes {
			if out.Status != "pass" || out.ExpectedVerdict != "not_detected" || out.ActualVerdict != "not_detected" {
				t.Fatalf("unexpected outcome: %+v", out)
			}
		}
	})

	// 2. Boolean signal detected E2E (boolean_candidate -> conservative inconclusive, exit 3).
	t.Run("boolean-signal-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Header.Get("X-Vintar-Test-Key") != e2eSyntheticCredential {
				t.Errorf("missing synthetic credential")
			}
			q := r.URL.Query().Get("q")
			w.WriteHeader(http.StatusOK)
			if strings.Contains(q, "1=2") {
				_, _ = w.Write([]byte("[] " + e2eResponseBodyMarker))
				return
			}
			_, _ = w.Write([]byte(`[{"id":1,"name":"sample"}] ` + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		boolCase := gen.casesByTy["sqli.boolean"]
		policy := buildGetRuntimePolicy(t, server.URL, []string{boolCase.id}, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", boolCase.file, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 6 {
			t.Fatalf("boolean signal detected: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Counts.Inconclusive != 1 ||
			len(rep.Outcomes) != 1 || rep.Outcomes[0].ActualVerdict != "inconclusive" ||
			rep.Outcomes[0].ActualReasonCode != "boolean_candidate" || rep.Outcomes[0].RequestCount != 6 {
			t.Fatalf("unexpected boolean signal report: %+v", rep)
		}
	})

	// 3. Boolean inconclusive E2E with 302 redirect (exit 3, proves no redirect following).
	t.Run("boolean-inconclusive-no-redirect", func(t *testing.T) {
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
			_, _ = w.Write([]byte("redirecting " + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		boolCase := gen.casesByTy["sqli.boolean"]
		policy := buildGetRuntimePolicy(t, server.URL, []string{boolCase.id}, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", boolCase.file, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 1 || redirectFollows.Load() != 0 {
			t.Fatalf("boolean redirect: requests=%d redirects=%d result=%+v", requests.Load(), redirectFollows.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Counts.Inconclusive != 1 ||
			len(rep.Outcomes) != 1 || rep.Outcomes[0].ActualVerdict != "inconclusive" {
			t.Fatalf("unexpected boolean inconclusive report: %+v", rep)
		}
	})

	// 4. Error signal detected E2E (dbms_error_disclosed -> conservative inconclusive, exit 3).
	t.Run("error-signal-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if strings.Contains(r.URL.Query().Get("q"), "'") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`org.postgresql.util.PSQLException: ERROR: syntax error at or near "'" ` + e2eResponseBodyMarker))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok " + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		errCase := gen.casesByTy["sqli.error"]
		policy := buildGetRuntimePolicy(t, server.URL, []string{errCase.id}, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", errCase.file, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 4 {
			t.Fatalf("error signal detected: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Counts.Inconclusive != 1 ||
			len(rep.Outcomes) != 1 || rep.Outcomes[0].ActualVerdict != "inconclusive" ||
			rep.Outcomes[0].ActualReasonCode != "dbms_error_disclosed" || rep.Outcomes[0].RequestCount != 4 {
			t.Fatalf("unexpected error signal report: %+v", rep)
		}
	})

	// 5. Error inconclusive E2E with 429 rate limit (exit 3, proves no retries).
	t.Run("error-inconclusive-no-retry", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited " + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		errCase := gen.casesByTy["sqli.error"]
		policy := buildGetRuntimePolicy(t, server.URL, []string{errCase.id}, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", errCase.file, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 1 {
			t.Fatalf("error inconclusive: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Counts.Inconclusive != 1 ||
			len(rep.Outcomes) != 1 || rep.Outcomes[0].ActualVerdict != "inconclusive" {
			t.Fatalf("unexpected error inconclusive report: %+v", rep)
		}
	})

	// 6. Time signal detected E2E (timing_pattern_matched -> conservative inconclusive, exit 3).
	t.Run("time-signal-detected", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if strings.Contains(r.URL.Query().Get("q"), "pg_sleep(0.5)") {
				time.Sleep(550 * time.Millisecond)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok " + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		timeCase := gen.casesByTy["sqli.time"]
		policy := buildGetRuntimePolicy(t, server.URL, []string{timeCase.id}, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", timeCase.file, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 9 {
			t.Fatalf("time signal detected: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Counts.Inconclusive != 1 ||
			len(rep.Outcomes) != 1 || rep.Outcomes[0].ActualVerdict != "inconclusive" ||
			rep.Outcomes[0].ActualReasonCode != "timing_pattern_matched" || rep.Outcomes[0].RequestCount != 9 {
			t.Fatalf("unexpected time signal report: %+v", rep)
		}
	})

	// 6b. Expectation mismatch E2E (expected_verdict=vulnerable, actual=not_detected -> fail, exit 1).
	t.Run("expectation-mismatch-exit-1", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("patched-item-list " + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesWithExpectedVerdict(t, root, binary, server.URL, "vulnerable")
		errCase := gen.casesByTy["sqli.error"]
		policy := buildGetRuntimePolicy(t, server.URL, []string{errCase.id}, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", errCase.file, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 1 || got.stderr != "" || requests.Load() != 4 {
			t.Fatalf("expectation mismatch: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "fail" || rep.ExitCode != 1 || rep.Counts.Fail != 1 ||
			len(rep.Outcomes) != 1 || rep.Outcomes[0].Status != "fail" ||
			rep.Outcomes[0].ExpectedVerdict != "vulnerable" || rep.Outcomes[0].ActualVerdict != "not_detected" {
			t.Fatalf("unexpected expectation mismatch report: %+v", rep)
		}
	})

	// 7. Time inconclusive E2E with 503 non-success status (exit 3, proves no retries).
	t.Run("time-inconclusive-no-retry", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("unavailable " + e2eResponseBodyMarker))
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		timeCase := gen.casesByTy["sqli.time"]
		policy := buildGetRuntimePolicy(t, server.URL, []string{timeCase.id}, "/items")

		got := runProductWithEnvTimeout(t, binary, gen.cwd, 30*time.Second, baseEnv(server.URL, policy),
			"sqli", "verify", "--cases", timeCase.file, "--authorized", "--rps", "10",
		)
		assertRedacted(t, got)
		if got.code != 3 || got.stderr != "" || requests.Load() != 1 {
			t.Fatalf("time inconclusive: requests=%d result=%+v", requests.Load(), got)
		}
		rep := parseAndValidateBatchReport(t, root, got.stdout)
		if rep.Status != "inconclusive" || rep.ExitCode != 3 || rep.Counts.Inconclusive != 1 ||
			len(rep.Outcomes) != 1 || rep.Outcomes[0].ActualVerdict != "inconclusive" {
			t.Fatalf("unexpected time inconclusive report: %+v", rep)
		}
	})

	// 8. Pre-send safety rejections: approval mismatch, non-loopback target, budget overflow (0 requests sent).
	t.Run("preflight-rejections", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startLoopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusOK)
		})

		gen := generateE2ECasesViaCLI(t, root, binary, server.URL)
		validPolicy := buildGetRuntimePolicy(t, server.URL, gen.allCaseIDs, "/items")

		// Approval mismatch on a later case in batch order while earlier cases are
		// validly approved: proves the entire batch is validated before any send.
		orderedIDs := append([]string(nil), gen.allCaseIDs...)
		slices.Sort(orderedIDs)
		partialMismatchPaths := make(map[string]string, len(orderedIDs))
		for _, id := range orderedIDs {
			partialMismatchPaths[id] = "/items"
		}
		partialMismatchPaths[orderedIDs[len(orderedIDs)-1]] = "/other"
		wrongPathPolicy := buildGetRuntimePolicyByCasePath(t, server.URL, orderedIDs, partialMismatchPaths)
		got := runProductWithEnvTimeout(t, binary, gen.cwd, 15*time.Second, baseEnv(server.URL, wrongPathPolicy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized",
		)
		assertRedacted(t, got)
		if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: operation: ") || requests.Load() != 0 {
			t.Fatalf("later-case approval mismatch was not rejected before send: requests=%d result=%+v", requests.Load(), got)
		}

		// Non-loopback target origin must fail on the loopback restriction itself,
		// not merely on a case/target origin mismatch.
		got = runProductWithEnvTimeout(t, binary, gen.cwd, 15*time.Second, baseEnv("https://example.invalid", validPolicy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized",
		)
		assertRedacted(t, got)
		if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "Error: input: target origin must be exact IPv4 or IPv6 loopback") || requests.Load() != 0 {
			t.Fatalf("non-loopback target was not rejected with loopback diagnostic before send: requests=%d result=%+v", requests.Load(), got)
		}

		// Budget overflow (19-request generated batch vs --max-requests 18).
		got = runProductWithEnvTimeout(t, binary, gen.cwd, 15*time.Second, baseEnv(server.URL, validPolicy),
			"sqli", "verify", "--cases", gen.outputDir, "--authorized", "--max-requests", "18",
		)
		assertRedacted(t, got)
		if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: ") || requests.Load() != 0 {
			t.Fatalf("budget overflow was not rejected before send: requests=%d result=%+v", requests.Load(), got)
		}
	})
}

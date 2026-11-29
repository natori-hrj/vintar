package acceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/report"
)

func checkOfflineVerify(t *testing.T, root, binary string) {
	cwd := t.TempDir()
	data := readFixture(t, root, "tests/golden/cases/post-json-time-v2.toml")
	const policy = `{
		"schema_version":1,"policy_type":"post_json_execution",
		"identities":[{"identity_id":"reviewed-user","credential_kind":"api_key_header","env_var":"VINTAR_TEST_UNSET_KEY","header_name":"X-Fixture-Key"}],
		"approvals":[{
			"case_id":"post-json-time","identity_id":"reviewed-user","credential_kind":"api_key_header",
			"credential_env_var":"VINTAR_TEST_UNSET_KEY","method":"POST","path":"/items",
			"origin":"https://golden.invalid","allowed_environment_classes":["isolated_test"],"allowed_side_effect":"no_side_effect",
			"operation_definition_sha256":"0000000000000000000000000000000000000000000000000000000000000000",
			"baseline_body_sha256":"5e5c0546e15bd689be19e8e151d0517b1ae9f6c96edfda7fbf930a72ae99056d"
		}],
		"limits":{"max_requests":9,"max_requests_per_second":5,"max_timeout_seconds":2,"max_response_size":8,"max_time_execution_seconds":15}
	}`
	env := []string{"VINTAR_TARGET_ORIGIN=https://golden.invalid", "VINTAR_RUNTIME_POLICY_JSON=" + policy}
	args := []string{"verify", "--cases", "case.toml", "--observations", "observations.json", "--authorized"}
	evidence := func(caseBytes []byte, fields string) string {
		return fmt.Sprintf(`{"schema_version":1,"cases":[{"case_id":"post-json-time","case_sha256":"%x","time":%s}]}`,
			sha256.Sum256(caseBytes), fields)
	}
	const pass = `{"RequestCount":9,"Predicates":{"BaselineSpanExceeded":false,"ControlSpanExceeded":false,"BaselineControlDifferenceExceeded":false,"DriftExceeded":false,"DelaySpanExceeded":false,"CandidateMedianMet":false,"CandidateMarginMet":false,"NoDelayConditionMet":true}}`
	mismatch := bytes.Replace(data, []byte(`expected_verdict = "not_detected"`), []byte(`expected_verdict = "vulnerable"`), 1)
	valid := evidence(data, pass)
	entry := strings.TrimSuffix(strings.SplitN(valid, `"cases":[`, 2)[1], `]}`)
	for _, tc := range []struct {
		name, input string
		caseBytes   []byte
		env         []string
		code        int
	}{
		{"pass-without-credential", valid, data, env, 0},
		{"fail", evidence(mismatch, pass), mismatch, env, 1},
		{"inconclusive", evidence(data, `{"RequestCount":2}`), data, env, 3},
		{"policy-denied", valid, data, []string{env[0], "VINTAR_RUNTIME_POLICY_JSON=" + strings.Replace(policy, `"/items"`, `"/other"`, 1)}, 2},
		{"policy-budget", valid, data, []string{env[0], "VINTAR_RUNTIME_POLICY_JSON=" + strings.Replace(policy, `"max_requests":9`, `"max_requests":8`, 1)}, 2},
		{"wrong-case-bytes", valid, mismatch, env, 2},
		{"wrong-check", strings.Replace(valid, `"time":`, `"error":`, 1), data, env, 2},
		{"unknown-case", strings.Replace(valid, "post-json-time", "private-unknown-id", 1), data, env, 2},
		{"duplicate-case", strings.TrimSuffix(valid, `]}`) + "," + entry + `]}`, data, env, 2},
		{"duplicate-key", strings.Replace(valid, `"RequestCount":9`, `"RequestCount":9,"RequestCount":2`, 1), data, env, 2},
		{"case-folded-key", strings.Replace(valid, `"RequestCount":9`, `"requestcount":9`, 1), data, env, 2},
		{"omitted-timing-predicate", strings.Replace(valid, `"DriftExceeded":false,`, "", 1), data, env, 2},
		{"unsupported-version", strings.Replace(valid, `"schema_version":1`, `"schema_version":2`, 1), data, env, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(cwd, "case.toml"), tc.caseBytes, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(cwd, "observations.json"), []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			got := runProductWithEnv(t, binary, cwd, tc.env, args...)
			if got.code != tc.code || strings.Contains(got.stderr, "private-unknown-id") {
				t.Fatalf("want exit %d and sanitized stderr, got %+v", tc.code, got)
			}
			if tc.code == 2 {
				if got.stdout != "" || !strings.HasPrefix(got.stderr, "Error: input: ") {
					t.Fatalf("invalid verification emitted a report: %+v", got)
				}
				return
			}
			if !strings.Contains(got.stderr, "not authenticated measurements") {
				t.Fatalf("missing evidence notice: %q", got.stderr)
			}
			if err := publishedSchemas(t, root)[batchSchema].Validate(decodeSchemaJSON(t, "offline verification", []byte(got.stdout))); err != nil {
				t.Fatal(err)
			}
			var batch report.Batch
			if err := json.Unmarshal([]byte(got.stdout), &batch); err != nil {
				t.Fatal(err)
			}
			if err := batch.ValidateSummary(got.code); err != nil {
				t.Fatal(err)
			}
			if again := runProductWithEnv(t, binary, cwd, tc.env, args...); again != got {
				t.Fatal("repeat verification changed the report")
			}
		})
	}
	t.Run("error-response-matches", func(t *testing.T) {
		data := readFixture(t, root, "tests/golden/cases/post-json-error-v2.toml")
		if err := os.WriteFile(filepath.Join(cwd, "case.toml"), data, 0600); err != nil {
			t.Fatal(err)
		}
		env := []string{env[0], "VINTAR_RUNTIME_POLICY_JSON=" + strings.Replace(policy, "post-json-time", "post-json-error", 1)}
		for _, tc := range []struct {
			name, matches string
			code          int
		}{
			{"explicit empty", `,"Matches":[]`, 0},
			{"missing", "", 2},
			{"null", `,"Matches":null`, 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				baseline := `{"Kind":"baseline","StatusCode":200,"Truncated":false` + tc.matches + `}`
				probe := strings.Replace(baseline, "baseline", "probe", 1)
				saved := fmt.Sprintf(`{"schema_version":1,"cases":[{"case_id":"post-json-error","case_sha256":"%x","error":{"Observations":[%s,%s,%s,%s]}}]}`,
					sha256.Sum256(data), baseline, probe, baseline, probe)
				if err := os.WriteFile(filepath.Join(cwd, "observations.json"), []byte(saved), 0600); err != nil {
					t.Fatal(err)
				}
				got := runProductWithEnv(t, binary, cwd, env, args...)
				if got.code != tc.code || tc.code == 2 && got.stdout != "" {
					t.Fatalf("want exit %d, got %+v", tc.code, got)
				}
			})
		}
	})
}

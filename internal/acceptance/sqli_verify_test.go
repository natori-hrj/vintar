package acceptance

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSQLIVerifyRealBinaryLoopback(t *testing.T) {
	var received atomic.Int64
	var responseMode atomic.Int64
	listener, listenErr := net.Listen("tcp4", "127.0.0.1:0")
	if listenErr != nil {
		t.Skipf("loopback listener unavailable: %v", listenErr)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/items" || r.Header.Get("X-Fixture-Key") != "fixture-key" {
			t.Errorf("request escaped reviewed contract: %s %s", r.Method, r.URL.Path)
		}
		if responseMode.Load() == 1 {
			_, _ = w.Write([]byte("response-over-cap"))
			return
		}
		if responseMode.Load() == 2 {
			// Outlast the 100 ms client deadline without depending on the
			// server-side request context observing peer cancellation.
			time.Sleep(250 * time.Millisecond)
			return
		}
		if responseMode.Load() == 3 {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read echoed request: %v", err)
				return
			}
			_, _ = w.Write(body)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Listener = listener
	server.Start()
	defer server.Close()
	root := repoRoot(t)
	binary := productBinary(t, root)
	cwd := t.TempDir()
	caseData := strings.ReplaceAll(string(readFixture(t, root, "tests/golden/cases/post-json-boolean-v2.toml")), "https://golden.invalid", server.URL)
	if err := os.WriteFile(filepath.Join(cwd, "case.toml"), []byte(caseData), 0600); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`{"schema_version":1,"policy_type":"post_json_execution","identities":[{"identity_id":"reviewed-user","credential_kind":"api_key_header","env_var":"VINTAR_FIXTURE_KEY","header_name":"X-Fixture-Key"}],"approvals":[{"case_id":"post-json-boolean","identity_id":"reviewed-user","credential_kind":"api_key_header","credential_env_var":"VINTAR_FIXTURE_KEY","method":"POST","path":"/items","origin":%q,"allowed_environment_classes":["isolated_test"],"allowed_side_effect":"no_side_effect","operation_definition_sha256":"0000000000000000000000000000000000000000000000000000000000000000","baseline_body_sha256":"5e5c0546e15bd689be19e8e151d0517b1ae9f6c96edfda7fbf930a72ae99056d"}],"limits":{"max_requests":6,"max_requests_per_second":10,"max_timeout_seconds":2,"max_response_size":1024,"max_time_execution_seconds":10}}`, server.URL)
	env := []string{"VINTAR_TARGET_ORIGIN=" + server.URL, "VINTAR_RUNTIME_POLICY_JSON=" + policy, "VINTAR_FIXTURE_KEY=fixture-key"}
	got := runProductWithEnv(t, binary, cwd, env, "sqli", "verify", "--cases", "case.toml", "--authorized", "--rps", "10")
	if got.code != 0 || got.stderr != "" || received.Load() != 6 || !strings.Contains(got.stdout, `"report_type":"regression_batch"`) {
		t.Fatalf("authorized loopback run: requests=%d result=%+v", received.Load(), got)
	}

	received.Store(0)
	denied := strings.Replace(policy, `"path":"/items"`, `"path":"/denied"`, 1)
	got = runProductWithEnv(t, binary, cwd, []string{env[0], "VINTAR_RUNTIME_POLICY_JSON=" + denied, env[2]}, "sqli", "verify", "--cases", "case.toml", "--authorized")
	if got.code != 2 || got.stdout != "" || received.Load() != 0 || !strings.HasPrefix(got.stderr, "Error: operation: ") {
		t.Fatalf("denial was not before credential/send: requests=%d result=%+v", received.Load(), got)
	}

	responseMode.Store(3)
	got = runProductWithEnv(t, binary, cwd, env, "sqli", "verify", "--cases", "case.toml", "--authorized", "--rps", "10")
	if got.code != 0 || !strings.Contains(got.stdout, `"actual_reason_code":"no_boolean_difference"`) {
		t.Fatalf("context-bound input echo was treated as evidence: %+v", got)
	}
	responseMode.Store(0)
	received.Store(0)

	got = runProductWithEnv(t, binary, cwd, env, "sqli", "verify", "--cases", "case.toml", "--authorized", "--max-requests", "5")
	if got.code != 2 || got.stdout != "" || received.Load() != 0 {
		t.Fatalf("aggregate resource limit was not enforced before send: %+v", got)
	}
	responseMode.Store(1)
	got = runProductWithEnv(t, binary, cwd, env, "sqli", "verify", "--cases", "case.toml", "--authorized", "--max-response-size", "1", "--rps", "10")
	if got.code != 3 || received.Load() != 1 || !strings.Contains(got.stdout, `"actual_reason_code":"truncated_response"`) {
		t.Fatalf("response cap was not reported as bounded evidence: requests=%d result=%+v", received.Load(), got)
	}
	received.Store(0)
	responseMode.Store(2)
	got = runProductWithEnv(t, binary, cwd, env, "sqli", "verify", "--cases", "case.toml", "--authorized", "--timeout", "0.1", "--rps", "10")
	if got.code != 2 || got.stdout != "" || received.Load() != 1 || !strings.HasPrefix(got.stderr, "Error: operation: ") {
		t.Fatalf("request timeout did not stop the batch: requests=%d result=%+v", received.Load(), got)
	}

	// Exercise signal-equivalent cooperative cancellation against the real
	// binary. A very low rate keeps the process waiting between requests.
	responseMode.Store(0)
	cmd := exec.Command(binary, "sqli", "verify", "--cases", "case.toml", "--authorized", "--rps", "0.1")
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for received.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 130 || stdout.Len() != 0 || received.Load() > 2 || !strings.HasPrefix(stderr.String(), "Error: interrupted: ") {
		t.Fatalf("cancellation did not stop new sends: requests=%d stdout=%q stderr=%q err=%v", received.Load(), &stdout, &stderr, err)
	}
}

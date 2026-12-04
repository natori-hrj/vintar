package acceptance

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate module at %s: %v", root, err)
	}
	return root
}

func readFixture(t *testing.T, root, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func goCommand(ctx context.Context, root, goos, goarch string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0",
		"GOOS="+goos, "GOARCH="+goarch)
	return cmd
}

func productBinary(t *testing.T, root string) string {
	t.Helper()
	if path, set := os.LookupEnv("VINTAR_TEST_BINARY"); set {
		if !filepath.IsAbs(path) {
			t.Fatal("VINTAR_TEST_BINARY must be an absolute path")
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat VINTAR_TEST_BINARY: %v", err)
		}
		if !info.Mode().IsRegular() {
			t.Fatal("VINTAR_TEST_BINARY must point to a regular file")
		}
		return path
	}
	name := "vintar"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(t.TempDir(), name)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := goCommand(ctx, root, runtime.GOOS, runtime.GOARCH,
		"build", "-mod=readonly", "-trimpath", "-o", path, "./cmd/vintar")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build product binary: %v\n%s", err, output)
	}
	return path
}

type invocation struct {
	code           int
	stdout, stderr string
}

func runProduct(t *testing.T, binary, cwd string, args ...string) invocation {
	t.Helper()
	return runProductWithEnv(t, binary, cwd, nil, args...)
}

func runProductWithEnv(t *testing.T, binary, cwd string, env []string, args ...string) invocation {
	t.Helper()
	return runProductWithEnvTimeout(t, binary, cwd, 10*time.Second, env, args...)
}

func runProductWithEnvTimeout(t *testing.T, binary, cwd string, timeout time.Duration, env []string, args ...string) invocation {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = cwd
	for _, entry := range cmd.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToUpper(key)
		switch key {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "HOME", "USERPROFILE":
			continue
		}
		if !strings.HasPrefix(key, "VINTAR_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+cwd, "USERPROFILE="+cwd)
	cmd.Env = append(cmd.Env, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%v: %v", args, ctx.Err())
	}
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() < 0 {
			t.Fatalf("execute %v: %v; stdout=%q stderr=%q", args, err, &stdout, &stderr)
		}
		code = exit.ExitCode()
	}
	return invocation{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func TestProductBinary(t *testing.T) {
	root := repoRoot(t)
	binary := productBinary(t, root)
	t.Logf("product binary: %s (%s/%s, test toolchain %s)", binary, runtime.GOOS, runtime.GOARCH, runtime.Version())

	t.Run("discover-offline", func(t *testing.T) { checkProductDiscovery(t, root, binary) })
	t.Run("verify-offline", func(t *testing.T) { checkOfflineVerify(t, root, binary) })
	t.Run("discover-limits", func(t *testing.T) { checkDiscoveryLimits(t, binary) })
	t.Run("review-draft-offline", func(t *testing.T) { checkReviewDraftCLI(t, root, binary) })
	t.Run("materialize-case-offline", func(t *testing.T) { checkMaterializeCaseCLI(t, binary) })
	t.Run("sqli-generate-offline", func(t *testing.T) { checkSQLIGenerateCLI(t, root, binary) })
	t.Run("offline-artifact-schemas", func(t *testing.T) { checkOfflineArtifactSchemas(t, root, binary) })
	t.Run("inventory-post-json-offline", func(t *testing.T) { checkPostInventoryCLI(t, root, binary) })
	t.Run("review-post-json-offline", func(t *testing.T) { checkPostReviewCLI(t, root, binary) })
	t.Run("filesystem-workspace-alias", func(t *testing.T) { checkAliasedWorkspace(t, root, binary) })
	t.Run("filesystem-concurrent-publication", func(t *testing.T) { checkConcurrentPublication(t, root, binary) })
	t.Run("filesystem-unsafe-paths", func(t *testing.T) { checkUnsafeWorkspacePaths(t, binary) })
	t.Run("http-single-local-request", func(t *testing.T) {
		type observation struct{ target, host string }
		received := make(chan observation, 4)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			received <- observation{r.Method + " " + r.RequestURI, r.Host}
			w.Header().Set("Location", "/another-resource")
			w.WriteHeader(http.StatusFound)
		}))
		defer server.Close()
		cwd := t.TempDir()
		host := strings.TrimPrefix(server.URL, "http://")
		bad := runProduct(t, binary, cwd, "http", "send", "-H", ":", "GET", server.URL)
		if bad.code != 2 || bad.stdout != "" || !strings.Contains(bad.stderr, "usage:") || len(received) != 0 {
			t.Fatalf("invalid header exit = %d, requests = %d, stderr = %q", bad.code, len(received), bad.stderr)
		}
		got := runProduct(t, binary, cwd, "http", "send", "-p", "x=one two+", "GET", server.URL+"/a%2Fb?ignored=1")
		if got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, "Status: 302\n") {
			t.Fatalf("unexpected HTTP output: %+v", got)
		}
		if !regexp.MustCompile(`(?m)^Response time: [0-9]+\.[0-9]{3}s$`).MatchString(got.stdout) {
			t.Fatalf("unexpected response time format: %q", got.stdout)
		}
		if len(received) != 1 || <-received != (observation{"GET /a%2Fb?x=one%20two%2B", host}) {
			t.Fatal("expected precisely one request with the approved bytes")
		}
		for _, extra := range [][]string{
			{"GET", server.URL + "/a/../b"},
			{"GET", server.URL + "/a/%2e/b"},
			{"GET", server.URL + "/?q={draft}"},
			{"GET", server.URL + "/#private-marker"},
			{"GET", strings.Replace(server.URL, "127.0.0.1", "127．0．0．1", 1) + "/private-marker"},
			{"-H", "Host: private-marker.invalid", "GET", server.URL},
		} {
			got := runProduct(t, binary, cwd, append([]string{"http", "send"}, extra...)...)
			if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "input:") ||
				strings.Contains(got.stderr, "private-marker") || len(received) != 0 {
				t.Fatalf("unsafe target or override was not safely refused: %+v, requests=%d", got, len(received))
			}
		}
		escaped := runProduct(t, binary, cwd, "http", "send", "GET", server.URL+"/?q=%7Bdraft%7D")
		if escaped.code != 0 || escaped.stderr != "" || len(received) != 1 ||
			<-received != (observation{"GET /?q=%7Bdraft%7D", host}) {
			t.Fatalf("valid escaped query was not preserved: %+v", escaped)
		}
	})

	for _, tc := range []struct {
		name  string
		args  []string
		code  int
		words []string
	}{
		{"root-help", []string{"--help"}, 0, []string{
			"version", "http", "discover", "inventory-post-json",
			"review-draft", "review-post-json", "materialize-case", "completion", "verify",
		}},
		{"http-help", []string{"http", "--help"}, 0, []string{"send"}},
		{"send-help", []string{"http", "send", "--help"}, 0, []string{"METHOD URL", "-timeout", "-header"}},
		{"discover-help", []string{"discover", "--help"}, 0, []string{"-spec", "-output", "-drafts-dir"}},
		{"verify-help", []string{"verify", "--help"}, 0, []string{"-cases", "-observations", "-authorized", "saved"}},
		{"sqli-root-help", []string{"sqli", "--help"}, 0, []string{"generate", "verify"}},
		{"sqli-generate-help", []string{"sqli", "generate", "--help"}, 0, []string{"-spec", "-draft", "-answers", "-review", "-config", "-output-dir"}},
		{"sqli-help", []string{"sqli", "verify", "--help"}, 0, []string{"-cases", "-authorized", "-max-requests", "-time-deadline"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runProduct(t, binary, t.TempDir(), tc.args...)
			if got.code != tc.code || got.stderr != "" {
				t.Fatalf("want exit %d and empty stderr; got %+v", tc.code, got)
			}
			for _, word := range tc.words {
				if !strings.Contains(got.stdout, word) {
					t.Errorf("help stdout missing %q: %q", word, got.stdout)
				}
			}
			for _, excluded := range []string{"materialize-post-json-case", "install-completion"} {
				if strings.Contains(got.stdout, excluded) {
					t.Errorf("help advertised unavailable functionality: %q", got.stdout)
				}
			}
		})
	}

	t.Run("version", func(t *testing.T) {
		got := runProduct(t, binary, t.TempDir(), "version")
		want := invocation{stdout: "Vintar v0.9.0\n"}
		if got != want {
			t.Fatalf("version: got %+v; want %+v", got, want)
		}
	})

	t.Run("manual-completion", func(t *testing.T) {
		cwd := t.TempDir()
		for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
			got := runProduct(t, binary, cwd, "completion", shell)
			if got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, "discover") ||
				!strings.Contains(got.stdout, "sqli") || !strings.Contains(got.stdout, "generate") || !strings.Contains(got.stdout, "verify") ||
				strings.Contains(got.stdout, "_VINTAR_COMPLETE") {
				t.Fatalf("completion for %s: %+v", shell, got)
			}
		}
		if entries, err := os.ReadDir(cwd); err != nil || len(entries) != 0 {
			t.Fatalf("completion wrote files: %v, %v", entries, err)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"extra-arg", []string{"version", "extra"}},
		{"root-no-args", nil},
		{"unknown-command", []string{"not-a-command"}},
		{"unknown-option", []string{"--not-an-option"}},
		{"missing-spec", []string{"discover", "--output=a.json"}},
		{"http-no-args", []string{"http"}},
		{"http-missing-url", []string{"http", "send", "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runProduct(t, binary, t.TempDir(), tc.args...)
			if got.code != 2 || got.stdout != "" || strings.TrimSpace(got.stderr) == "" ||
				strings.Contains(got.stderr, "not available") {
				t.Fatalf("want a parse diagnostic on stderr only and exit 2; got %+v", got)
			}
		})
	}

	// Suspended and unavailable commands have no parser or dispatch route.
	for _, args := range [][]string{
		{"materialize-post-json-case", "--help"},
	} {
		t.Run(args[0]+"-unavailable", func(t *testing.T) {
			cwd := t.TempDir()
			got := runProduct(t, binary, cwd, args...)
			if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "not available") {
				t.Fatalf("want unavailable on stderr only and exit 2; got %+v", got)
			}
			entries, err := os.ReadDir(cwd)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("unavailable command wrote files: %v", entries)
			}
		})
	}
}

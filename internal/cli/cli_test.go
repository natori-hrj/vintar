package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunFailuresAreClassifiedAndRedacted(t *testing.T) {
	const secret = "private-input-527"
	const target = "https://fixture.invalid/" + secret
	for _, tc := range []struct {
		name     string
		args     []string
		category string
	}{
		{"missing command", nil, "usage"},
		{"unknown command", []string{secret}, "usage"},
		{"invalid flag", []string{"discover", "--" + secret}, "usage"},
		{"unexpected argument", []string{"version", secret}, "usage"},
		{"missing required flag", []string{"review-draft", "--spec", secret}, "usage"},
		{"empty selection", []string{"discover", "-spec", secret, "-output", "out.json", "-selection="}, "usage"},
		{"exclusive output modes", []string{"discover", "-spec", secret, "-output", "out.json", "-drafts-dir", "drafts"}, "usage"},
		{"missing verify authorization", []string{"verify", "-cases", secret, "-observations", "saved.json"}, "usage"},
		{"missing active authorization", []string{"sqli", "verify", "--cases", secret}, "usage"},
		{"missing authz subcommand", []string{"authz"}, "usage"},
		{"unknown authz subcommand", []string{"authz", secret}, "usage"},
		{"missing authz authorization", []string{"authz", "verify", "--cases", secret}, "usage"},
		{"missing authz cases", []string{"authz", "verify", "--authorized"}, "usage"},
		{"missing sqli subcommand", []string{"sqli"}, "usage"},
		{"unknown sqli subcommand", []string{"sqli", secret}, "usage"},
		{"missing sqli generate flags", []string{"sqli", "generate", "--spec", secret}, "usage"},
		{"conflicting sqli generate modes", []string{"sqli", "generate", "--spec", "s.json", "--draft", "d.json", "--inventory", "i.json", "--answers", "a.json", "--review", "r.json", "--config", "c.toml", "--output-dir", "out"}, "usage"},
		{"empty sqli generate flag", []string{"sqli", "generate", "--spec=", "--draft", "d.json", "--answers", "a.json", "--review", "r.json", "--config", "c.toml", "--output-dir", "out"}, "usage"},
		{"unexpected sqli generate operand", []string{"sqli", "generate", "--spec", "s.json", "--draft", "d.json", "--answers", "a.json", "--review", "r.json", "--config", "c.toml", "--output-dir", "out", secret}, "usage"},
		{"invalid duration", []string{"http", "send", "--timeout", secret, "GET", target}, "usage"},
		{"duration bound", []string{"http", "send", "--timeout", "61s", "GET", target}, "input"},
		{"methods are literal", []string{"http", "send", "poſt", target}, "input"},
		{"malformed header", []string{"http", "send", "-H", secret, "GET", target}, "usage"},
		{"invalid header", []string{"http", "send", "-H", "Name: before\r\n" + secret, "GET", target}, "input"},
		{"Host override", []string{"http", "send", "-H", "hOsT: " + secret, "GET", target}, "input"},
		{"Go flag ordering", []string{"http", "send", "GET", target, "-t", "5s"}, "usage"},
		{"userinfo", []string{"http", "send", "GET", "https://" + secret + "@fixture.invalid/"}, "input"},
		{"unsupported shell", []string{"completion", secret}, "input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			code := Run(t.Context(), tc.args, &out, &stderr)
			if code != 2 || out.Len() != 0 || !strings.HasPrefix(stderr.String(), "Error: "+tc.category+": ") ||
				strings.Contains(stderr.String(), secret) {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, &out, &stderr)
			}
		})
	}
}

func TestRunHTTPSendLocal(t *testing.T) {
	type observed struct{ method, host, target, body, cookie, mode string }
	received := make(chan observed, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("read local fixture request")
		}
		received <- observed{r.Method, r.Host, r.RequestURI, string(body), r.Header.Get("Cookie"), r.Header.Get("X-Mode")}
		w.Header().Set("Location", "/should-not-follow")
		w.WriteHeader(http.StatusFound)
		io.WriteString(w, "ok")
	}))
	defer server.Close()
	var out, stderr bytes.Buffer
	args := []string{"http", "send", "-p", "q=a b+", "--param=q=", "-C", "first=one", "-C", "second=two",
		"-C", "first=last", "-H", "x-mode: first", "-H", "X-Mode: second", "-body", "sample", "-t", "500ms", "--",
		"POST", server.URL + "/a%2Fb/path-marker?old=query-marker"}
	if code := Run(t.Context(), args, &out, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit=%d stderr=%q", code, &stderr)
	}
	if len(received) != 1 {
		t.Fatalf("wanted exactly one request, observed %d", len(received))
	}
	host := strings.TrimPrefix(server.URL, "http://")
	if got := <-received; got != (observed{"POST", host, "/a%2Fb/path-marker?q=a%20b%2B&q=", "sample", "first=last; second=two", "second"}) {
		t.Fatalf("unexpected local request: %+v", got)
	}
	if !strings.HasPrefix(out.String(), "Target: "+server.URL+"\nMethod: POST\nStatus: 302\n") ||
		!strings.Contains(out.String(), "Content size: 2 bytes\n") ||
		strings.Contains(out.String(), "marker") {
		t.Fatalf("unexpected or unsanitized output: %q", out.String())
	}
}

func TestCompletionWritesOnlyStdout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("_VINTAR_COMPLETE", "complete_words")
	profile := filepath.Join(home, ".bashrc")
	const original = "# user configuration\n"
	if err := os.WriteFile(profile, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			var out, stderr bytes.Buffer
			code := Run(t.Context(), []string{"completion", shell}, &out, &stderr)
			if code != 0 || stderr.Len() != 0 || !strings.Contains(out.String(), "discover") ||
				strings.Contains(out.String(), "_VINTAR_COMPLETE") || !strings.Contains(out.String(), "materialize-case") ||
				!strings.Contains(out.String(), "sqli") || !strings.Contains(out.String(), "authz") || !strings.Contains(out.String(), "generate") || !strings.Contains(out.String(), "verify") {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, &out, &stderr)
			}
			if (shell == "powershell" || shell == "pwsh") &&
				!strings.Contains(out.String(), "$words.Count -eq 3 -and $words[2].Extent.EndOffset -lt $cursorPosition") {
				t.Fatalf("powershell completion missing third-word cursor boundary check: %q", out.String())
			}
		})
	}
	if got, err := os.ReadFile(profile); err != nil || string(got) != original {
		t.Fatalf("profile changed: %q, %v", got, err)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 1 {
		t.Fatalf("completion created configuration: %v, %v", entries, err)
	}
}

func TestCancelledRun(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, stderr bytes.Buffer
	if code := Run(ctx, []string{"version"}, &out, &stderr); code != 130 ||
		out.Len() != 0 || !strings.HasPrefix(stderr.String(), "Error: interrupted: ") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, &out, &stderr)
	}
}

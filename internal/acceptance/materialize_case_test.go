package acceptance

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/natori-hrj/vintar/internal/casefile"
)

func checkMaterializeCaseCLI(t *testing.T, binary string) {
	cwd := t.TempDir()
	const spec = `{"openapi":"3.1.0","paths":{"/items":{"get":{"parameters":[{"name":"z","in":"query","schema":{"type":"string"}},{"name":"q","in":"query","schema":{"type":"string"}},{"name":"a","in":"query","schema":{"type":"integer"}}]}}}}`
	writeOfflineFixture(t, cwd, "openapi.json", []byte(spec))
	inventoryRun := runProduct(t, binary, cwd, "discover", "--spec", "openapi.json", "--output", "inventory.json")
	if inventoryRun.code != 0 {
		t.Fatalf("inventory: %+v", inventoryRun)
	}
	var inventory struct {
		Operations []struct {
			Inputs []struct {
				ID, Name string
			} `json:"inputs"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(readFixture(t, cwd, "inventory.json"), &inventory); err != nil {
		t.Fatal(err)
	}
	var id string
	for _, input := range inventory.Operations[0].Inputs {
		if input.Name == "q" {
			id = input.ID
		}
	}
	if id == "" {
		t.Fatal("inventory omitted q")
	}
	writeOfflineFixture(t, cwd, "selection.toml", []byte("version = 1\napproved = [\""+id+"\"]\n"))
	if got := runProduct(t, binary, cwd, "discover", "--spec", "openapi.json", "--selection", "selection.toml", "--drafts-dir", "drafts"); got.code != 0 {
		t.Fatalf("draft: %+v", got)
	}
	answers := []byte(`{"version":1,"expected_verdict":"not_detected","parameters":{"a":{"value":7},"q":{"value":"private-baseline"},"z":{"value":"last"}}}`)
	writeOfflineFixture(t, cwd, "answers.json", answers)
	if got := runProduct(t, binary, cwd, "review-draft", "--spec", "openapi.json", "--draft", "drafts/drafts.json", "--input-id", id, "--answers", "answers.json", "--output", "review.json"); got.code != 0 {
		t.Fatalf("review: %+v", got)
	}
	config := `config_version = 1
input_id = "` + id + `"
[target]
	url = "http://127.0.0.1:1/items"
	allowed_origin = "http://127.0.0.1:1"
[injection]
location = "query"
name = "q"
occurrence = 0
mode = "append"
[probes]
selection = "explicit"
true_payload = "reviewed-true"
false_payload = "reviewed-false"
[limits]
max_requests = 6
requests_per_second = 2.0
timeout_seconds = 5.0
`
	writeOfflineFixture(t, cwd, "config.toml", []byte(config))
	args := []string{"materialize-case", "--spec", "openapi.json", "--draft", "drafts/drafts.json", "--answers", "answers.json", "--review", "review.json", "--config", "config.toml", "--output", "case.toml"}
	got := runProduct(t, binary, cwd, args...)
	if got.code != 0 || got.stderr != "" {
		t.Fatalf("materialize: %+v", got)
	}
	var summary struct {
		SchemaVersion int    `json:"schema_version"`
		ReportType    string `json:"report_type"`
		CaseID        string `json:"case_id"`
		MaxRequests   int    `json:"max_requests"`
	}
	if json.Unmarshal([]byte(got.stdout), &summary) != nil || summary.SchemaVersion != 1 ||
		summary.ReportType != "regression_case_materialization_summary" || summary.MaxRequests != 6 {
		t.Fatalf("summary: %q", got.stdout)
	}
	content := readFixture(t, cwd, "case.toml")
	parsed, err := casefile.Parse(content)
	if err != nil || parsed.ID != summary.CaseID || parsed.Version != casefile.Version1 ||
		len(parsed.Request.Params) != 3 || parsed.Request.Params[0].Name != "a" ||
		parsed.Request.Params[1].Name != "q" || parsed.Request.Params[2].Name != "z" {
		t.Fatalf("case: %+v, %v", parsed, err)
	}
	if bytes.Contains(content, []byte("selection")) {
		t.Fatal("case contains review controls or materialization used the network")
	}
	if repeat := runProduct(t, binary, cwd, args...); repeat.code != 0 || repeat.stderr != "" || !bytes.Equal(readFixture(t, cwd, "case.toml"), content) {
		t.Fatalf("identical publication was not reused: %+v", repeat)
	}

	for _, link := range []struct {
		name   string
		target string
		create func(string, string) error
	}{
		{"symlink", "config.toml", os.Symlink},
		{"hardlink", "config.toml", os.Link},
		{"hardlink-identical", "case.toml", os.Link},
	} {
		t.Run("output-"+link.name, func(t *testing.T) {
			target := filepath.Join(cwd, link.target)
			output := filepath.Join(cwd, link.name+".toml")
			if err := link.create(target, output); err != nil {
				if link.name == "symlink" {
					t.Skipf("symlink unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer os.Remove(output)
			targetBefore := readFixture(t, cwd, link.target)
			before, err := os.Lstat(output)
			if err != nil {
				t.Fatal(err)
			}
			linkedArgs := append(append([]string(nil), args[:len(args)-1]...), filepath.Base(output))
			got := runProduct(t, binary, cwd, linkedArgs...)
			if got.code != 2 || got.stdout != "" || got.stderr == "" {
				t.Fatalf("linked output was accepted: %+v", got)
			}
			if link.target == "case.toml" && !strings.Contains(got.stderr, "Cannot safely publish or reuse the case.") {
				t.Fatalf("unreadable linked output was reported as a content conflict: %+v", got)
			}
			after, err := os.Lstat(output)
			if err != nil || !os.SameFile(before, after) || !bytes.Equal(readFixture(t, cwd, link.target), targetBefore) {
				t.Fatalf("failed publication changed the link or its target: %v", err)
			}
		})
	}

	t.Run("concurrent-output", func(t *testing.T) {
		otherConfig := strings.Replace(config, "timeout_seconds = 5.0", "timeout_seconds = 6.0", 1)
		writeOfflineFixture(t, cwd, "other-config.toml", []byte(otherConfig))
		otherArgs := append([]string(nil), args...)
		otherArgs[len(otherArgs)-3] = "other-config.toml"
		otherArgs[len(otherArgs)-1] = "other-case.toml"
		if got := runProduct(t, binary, cwd, otherArgs...); got.code != 0 {
			t.Fatalf("second reference case: %+v", got)
		}
		otherContent := readFixture(t, cwd, "other-case.toml")
		if bytes.Equal(content, otherContent) {
			t.Fatal("reference cases must differ")
		}
		firstArgs := append([]string(nil), args...)
		firstArgs[len(firstArgs)-1] = "race/shared.toml"
		otherArgs[len(otherArgs)-1] = "race/shared.toml"
		start := make(chan struct{})
		var group sync.WaitGroup
		var results [2]invocation
		for index, command := range [][]string{firstArgs, otherArgs} {
			group.Go(func() {
				<-start
				results[index] = runProduct(t, binary, cwd, command...)
			})
		}
		close(start)
		group.Wait()
		want := content
		if results[1].code == 0 {
			results[0], results[1] = results[1], results[0]
			want = otherContent
		}
		if results[0].code != 0 || results[1].code != 2 || results[1].stdout != "" ||
			!bytes.Equal(readFixture(t, cwd, "race/shared.toml"), want) {
			t.Fatalf("expected one complete publication and one conflict: %+v", results)
		}
		entries, err := os.ReadDir(filepath.Join(cwd, "race"))
		if err != nil || len(entries) != 1 || entries[0].Name() != "shared.toml" {
			t.Fatalf("publication left staging files: %v, %v", entries, err)
		}
	})

	// Every input label remains reserved even after it has been read. Use
	// TOML-looking aliases where the input format permits them so output
	// validation reaches the normalized path-alias check.
	aliases := []struct{ flag, source, alias, message string }{
		{"--spec", "openapi.json", "openapi.json", ".toml filename"},
		{"--draft", "drafts/drafts.json", "draft.toml", "input path"},
		{"--answers", "answers.json", "answers.toml", "input path"},
		{"--review", "review.json", "review.toml", "input path"},
		{"--config", "config.toml", "config.toml", "input path"},
	}
	for _, tc := range aliases {
		t.Run("output-alias-"+tc.flag[2:], func(t *testing.T) {
			if tc.alias != tc.source {
				writeOfflineFixture(t, cwd, tc.alias, readFixture(t, cwd, tc.source))
			}
			before := readFixture(t, cwd, tc.alias)
			aliasArgs := append([]string(nil), args...)
			for index := 0; index < len(aliasArgs)-1; index++ {
				if aliasArgs[index] == tc.flag {
					aliasArgs[index+1] = "./" + tc.alias
				}
			}
			aliasArgs[len(aliasArgs)-1] = tc.alias
			failed := runProduct(t, binary, cwd, aliasArgs...)
			if failed.code != 2 || failed.stdout != "" || !strings.Contains(failed.stderr, tc.message) ||
				!bytes.Equal(readFixture(t, cwd, tc.alias), before) {
				t.Fatalf("input/output alias was not rejected intact: %+v", failed)
			}
		})
	}

	reject := func(name string, mutate func(), message string) {
		t.Helper()
		mutate()
		other := append([]string(nil), args...)
		other[len(other)-1] = name + ".toml"
		failed := runProduct(t, binary, cwd, other...)
		if failed.code != 2 || failed.stdout != "" || !strings.Contains(failed.stderr, message) ||
			strings.Contains(failed.stderr, "private-baseline") {
			t.Fatalf("unsafe input accepted: %+v", failed)
		}
		if _, err := os.Lstat(filepath.Join(cwd, name+".toml")); !os.IsNotExist(err) {
			t.Fatalf("failure published output: %v", err)
		}
	}
	review := readFixture(t, cwd, "review.json")
	reject("malformed", func() { writeOfflineFixture(t, cwd, "review.json", []byte(`{"schema_version":2`)) }, "Cannot read review report")
	writeOfflineFixture(t, cwd, "review.json", review)
	reject("version", func() {
		writeOfflineFixture(t, cwd, "review.json", bytes.Replace(review, []byte(`"schema_version":2`), []byte(`"schema_version":1`), 1))
	}, "Invalid review schema version")
	writeOfflineFixture(t, cwd, "review.json", review)
	reject("inconsistent", func() {
		writeOfflineFixture(t, cwd, "answers.json", bytes.Replace(answers, []byte(`not_detected`), []byte(`vulnerable`), 1))
	}, "no longer matches")
	writeOfflineFixture(t, cwd, "answers.json", answers)
	reject("stale", func() { writeOfflineFixture(t, cwd, "openapi.json", append([]byte(spec), '\n')) }, "Draft bundle is stale")
	writeOfflineFixture(t, cwd, "openapi.json", []byte(spec))
	reject("unauthorized", func() {
		writeOfflineFixture(t, cwd, "config.toml", []byte(strings.Replace(config, "[injection]", "headers = \"secret\"\n[injection]", 1)))
	}, "Supply only explicit url")
	writeOfflineFixture(t, cwd, "config.toml", []byte(config))

	writeOfflineFixture(t, cwd, "case.toml", []byte("existing notes\n"))
	conflict := runProduct(t, binary, cwd, args...)
	if conflict.code != 2 || conflict.stdout != "" || string(readFixture(t, cwd, "case.toml")) != "existing notes\n" {
		t.Fatalf("different output was not preserved: %+v", conflict)
	}
}

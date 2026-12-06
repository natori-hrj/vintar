package acceptance

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type goreleaserConfig struct {
	Archives []struct {
		ID    string      `yaml:"id"`
		Files []yaml.Node `yaml:"files"`
	} `yaml:"archives"`
}

type goreleaserArchiveFile struct {
	Src         string `yaml:"src"`
	Dst         string `yaml:"dst"`
	StripParent bool   `yaml:"strip_parent"`
}

func TestDistributionDocsContract(t *testing.T) {
	root := repoRoot(t)

	cliSrc := mustReadRepoFile(t, root, "internal/cli/cli.go")
	verMatch := regexp.MustCompile(`var version = "(v[0-9]+\.[0-9]+\.[0-9]+)"`).FindStringSubmatch(cliSrc)
	if len(verMatch) != 2 {
		t.Fatalf("could not extract release version from internal/cli/cli.go")
	}
	releaseTag := verMatch[1]

	readme := mustReadRepoFile(t, root, "README.md")
	distDoc := mustReadRepoFile(t, root, "docs/distribution.md")
	goreleaserSrc := mustReadRepoFile(t, root, "goreleaser.yml")

	t.Run("installer URLs pinned to release tag", func(t *testing.T) {
		wantSnippet := "https://raw.githubusercontent.com/natori-hrj/vintar/" + releaseTag + "/contrib/install.sh \\\n  | sh -s -- -b ./bin " + releaseTag
		for name, content := range map[string]string{
			"README.md":            readme,
			"docs/distribution.md": distDoc,
		} {
			if strings.Contains(content, "/main/contrib/install.sh") {
				t.Errorf("%s still references contrib/install.sh from main", name)
			}
			if !strings.Contains(content, wantSnippet) {
				t.Errorf("%s does not pin both installer URL and version argument to %s", name, releaseTag)
			}
		}
	})

	t.Run("archive license list matches goreleaser", func(t *testing.T) {
		var cfg goreleaserConfig
		if err := yaml.Unmarshal([]byte(goreleaserSrc), &cfg); err != nil {
			t.Fatalf("parse goreleaser.yml: %v", err)
		}
		if len(cfg.Archives) == 0 {
			t.Fatalf("goreleaser.yml defines no archives")
		}
		for _, archive := range cfg.Archives {
			if !archiveBundlesHostnameTablesLicense(t, archive.Files) {
				t.Errorf("goreleaser.yml archive %q does not bundle internal/authorization/hostname_tables.LICENSE into licenses/hostname_tables.LICENSE", archive.ID)
			}
		}
		if !strings.Contains(distDoc, "`licenses/hostname_tables.LICENSE`") {
			t.Errorf("docs/distribution.md must document bundled licenses/hostname_tables.LICENSE")
		}
		if !strings.Contains(distDoc, "starting with v0.9.0") {
			t.Errorf("docs/distribution.md must note that licenses/hostname_tables.LICENSE starts in v0.9.0")
		}
	})

	t.Run("RPM example downloads checksum manifest before verifying", func(t *testing.T) {
		rpmBlock := regexp.MustCompile("(?s)RPM packages use the same names and verification step:.*?```sh\n(.*?)\n```").FindStringSubmatch(distDoc)
		if len(rpmBlock) != 2 {
			t.Fatalf("could not find RPM installation code block in docs/distribution.md")
		}
		block := rpmBlock[1]
		dlIdx := strings.Index(block, "vintar_VERSION_checksums.txt")
		checkIdx := strings.Index(block, "sha256sum -c vintar_VERSION_checksums.txt")
		if dlIdx < 0 || checkIdx < 0 || dlIdx >= checkIdx {
			t.Errorf("RPM installation block must download vintar_VERSION_checksums.txt before running sha256sum -c:\n%s", block)
		}
	})

	t.Run("Cosign bundle verification notes v3 and v2.4.1+ requirement", func(t *testing.T) {
		if !strings.Contains(distDoc, "Cosign v3") {
			t.Errorf("docs/distribution.md must specify Cosign v3 or newer for Sigstore Bundle v0.3 verification")
		}
		if !strings.Contains(distDoc, "Cosign v2.4.1") || !strings.Contains(distDoc, "--new-bundle-format") {
			t.Errorf("docs/distribution.md must specify Cosign v2.4.1 or newer with --new-bundle-format")
		}
	})
}

func archiveBundlesHostnameTablesLicense(t *testing.T, files []yaml.Node) bool {
	t.Helper()
	for i := range files {
		if files[i].Kind != yaml.MappingNode {
			continue
		}
		var entry goreleaserArchiveFile
		if err := files[i].Decode(&entry); err != nil {
			t.Fatalf("decode goreleaser archive file entry: %v", err)
		}
		if entry.Src == "internal/authorization/hostname_tables.LICENSE" &&
			entry.Dst == "licenses" &&
			entry.StripParent {
			return true
		}
	}
	return false
}

func mustReadRepoFile(t *testing.T, root, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

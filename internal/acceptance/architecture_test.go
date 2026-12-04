package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

const modulePath = "github.com/natori-hrj/vintar"
const tomlModule = "github.com/pelletier/go-toml/v2"
const httpTransportPackage = "internal/execution/internal/httpio"
const policyReaderPackage = "internal/execution/internal/policyfile"
const sysModule = "golang.org/x/sys"
const netModule = "golang.org/x/net"
const textModule = "golang.org/x/text"
const yamlModule = "go.yaml.in/yaml/v3"

type listedPackage struct {
	ImportPath string
	Imports    []string
	Deps       []string
	Standard   bool
	Module     *struct{ Path string }
}

func TestProductArchitecture(t *testing.T) {
	root := repoRoot(t)
	for _, target := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"} {
		t.Run(target, func(t *testing.T) {
			goos, goarch, _ := strings.Cut(target, "/")
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			// Include unlinked production packages too, and deliberately do not
			// include -test: jsonschema is a test dependency, not a product one.
			cmd := goCommand(ctx, root, goos, goarch, "list", "-mod=readonly", "-deps", "-json",
				"./cmd/vintar", "./internal/...")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list for %s: %v\n%s", target, err, &stderr)
			}
			decoder := json.NewDecoder(bytes.NewReader(output))
			foundEntry := false
			for {
				var pkg listedPackage
				err := decoder.Decode(&pkg)
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("decode go list output: %v", err)
				}
				foundEntry = foundEntry || pkg.ImportPath == modulePath+"/cmd/vintar"
				checkProductPackage(t, pkg)
			}
			if !foundEntry {
				t.Fatal("missing product entry in go list output")
			}
		})
	}
}

func checkProductPackage(t *testing.T, pkg listedPackage) {
	t.Helper()
	path := pkg.ImportPath
	switch {
	case pkg.Standard:
		// unsafe/syscall may occur inside the Go standard library (e.g. os).
		// Direct imports by project code are rejected below.
	case pkg.Module != nil && (pkg.Module.Path == tomlModule || pkg.Module.Path == yamlModule || pkg.Module.Path == sysModule || pkg.Module.Path == textModule || (pkg.Module.Path == netModule && path == netModule+"/idna")):
		for _, dep := range pkg.Imports {
			if dep == "net" && path == sysModule+"/windows" {
				// golang.org/x/sys/windows references net.IP in SocketAddress.IP.
				continue
			}
			if dep == "os/exec" || dep == "plugin" || dep == "C" || dep == "net" || strings.HasPrefix(dep, "net/http") {
				t.Errorf("unsafe dependency: %s imports %s", path, dep)
			}
		}
	case strings.HasPrefix(path, modulePath+"/"):
		checkProductImports(t, strings.TrimPrefix(path, modulePath+"/"), pkg.Imports, pkg.Deps)
	default:
		t.Errorf("unapproved product dependency %s (JSON Schema validation belongs in tests only)", path)
	}
}

func checkProductImports(t *testing.T, path string, imports, deps []string) {
	t.Helper()
	// Edges allowed by the foundation layering, not edges that are required.
	allowed := map[string][]string{
		"cmd/vintar":                    {"internal/cli"},
		"internal/authorization":        {"internal/httpurl", "internal/strictjson"},
		"internal/authorization/caseio": {"internal/authorization", "internal/localfs"},
		"internal/cli":                  {"internal/authorization", "internal/authorization/caseio", "internal/casefile", "internal/decision", "internal/discovery", "internal/execution", "internal/localfs", "internal/report", "internal/strictjson"},
		"internal/casefile":             {"internal/httpurl", "internal/localfs", "internal/strictjson"},
		"internal/decision":             nil,
		"internal/discovery":            {"internal/httpurl", "internal/sqliprofile", "internal/strictjson"},
		"internal/execution":            {httpTransportPackage, policyReaderPackage, "internal/authorization", "internal/httpurl", "internal/strictjson"},
		httpTransportPackage:            {"internal/httpurl"},
		"internal/httpurl":              nil,
		policyReaderPackage:             nil,
		"internal/report":               {"internal/authorization", "internal/decision", "internal/strictjson"},
		"internal/sqliprofile":          {"internal/decision"},
		"internal/strictjson":           nil,
		"internal/localfs":              nil,
		"internal/acceptance":           nil, // Test-only; no product package may import it.
	}
	edges, ok := allowed[path]
	if !ok {
		t.Errorf("unapproved foundation package: %s", path)
	}
	if path == "internal/sqliprofile" {
		allowedDirect := map[string]bool{
			"errors":                          true,
			"math":                            true,
			"regexp":                          true,
			"slices":                          true,
			"strconv":                         true,
			"strings":                         true,
			"unicode":                         true,
			"unicode/utf8":                    true,
			modulePath + "/internal/decision": true,
		}
		for _, dep := range imports {
			if !allowedDirect[dep] {
				t.Errorf("pure offline package imports unapproved dependency: %s imports %s", path, dep)
			}
		}
		for _, dep := range deps {
			switch dep {
			case "os", "os/exec", "io/fs", "io/ioutil", "path/filepath", "net", "net/http", "syscall":
				t.Errorf("pure offline package transitively depends on I/O or OS package: %s depends on %s", path, dep)
			}
		}
	}
	if path == "internal/authorization" {
		for _, dep := range imports {
			switch dep {
			case "os", "os/exec", "io/fs", "io/ioutil", "path/filepath", "net", "net/http", "crypto/tls", "syscall":
				t.Errorf("pure offline authorization package imports I/O, OS, or network package: %s imports %s", path, dep)
			}
		}
		for _, dep := range deps {
			switch dep {
			case "os/exec", "net", "net/http", "crypto/tls", "net/rpc", "net/smtp":
				t.Errorf("pure offline authorization package transitively depends on exec or network transport: %s depends on %s", path, dep)
			}
		}
	}
	if path == "internal/authorization/caseio" {
		for _, dep := range deps {
			switch dep {
			case "net/http", "crypto/tls", "net/rpc", "net/smtp":
				t.Errorf("offline authorization loader transitively depends on network transport: %s depends on %s", path, dep)
			}
		}
	}
	if path == "internal/discovery" {
		for _, dep := range deps {
			switch dep {
			case "net", "net/http", "crypto/tls", "net/rpc", "net/smtp":
				t.Errorf("offline discovery package transitively depends on network transport: %s depends on %s", path, dep)
			}
		}
	}
	for _, dep := range imports {
		switch {
		case dep == "os" && (path == "internal/authorization" || path == "internal/decision" || path == "internal/report" || path == "internal/discovery" || path == "internal/sqliprofile"):
			t.Errorf("pure offline package imports files or environment: %s imports %s", path, dep)
		case dep == "syscall" && (path == policyReaderPackage || path == "internal/localfs"):
			// Local file readers use platform open flags and handle metadata.
		case dep == "C", dep == "unsafe", dep == "syscall", dep == "os/exec", dep == "plugin":
			t.Errorf("unsafe direct import: %s imports %s", path, dep)
		case dep == "net" || dep == "net/http" || dep == "crypto/tls":
			if path != httpTransportPackage {
				t.Errorf("transport dependency outside %s: %s imports %s", httpTransportPackage, path, dep)
			}
		case dep == "net/http/cookiejar" && path == httpTransportPackage:
			// Per-identity cookie jar isolation stays inside httpio.
		case strings.HasPrefix(dep, "net/http/") || dep == "net/rpc" || dep == "net/smtp":
			t.Errorf("unapproved network dependency: %s imports %s", path, dep)
		case dep == tomlModule || strings.HasPrefix(dep, tomlModule+"/"):
			if (path != "internal/authorization" && path != "internal/casefile" && path != "internal/cli" && path != "internal/discovery") || dep != tomlModule {
				t.Errorf("TOML decoding must stay with case and offline inputs: %s imports %s", path, dep)
			}
		case dep == sysModule || strings.HasPrefix(dep, sysModule+"/"):
			if path != "internal/localfs" || (dep != sysModule+"/unix" && dep != sysModule+"/windows") {
				t.Errorf("OS syscall wrapper must stay in localfs: %s imports %s", path, dep)
			}
		case dep == netModule || strings.HasPrefix(dep, netModule+"/"):
			if path != "internal/authorization" || dep != netModule+"/idna" {
				t.Errorf("IDNA decoding must stay offline in authorization: %s imports %s", path, dep)
			}
		case dep == textModule || strings.HasPrefix(dep, textModule+"/"):
			if path != "internal/authorization" || dep != textModule+"/unicode/norm" {
				t.Errorf("Unicode normalization must stay offline in authorization: %s imports %s", path, dep)
			}
		case dep == yamlModule || strings.HasPrefix(dep, yamlModule+"/"):
			if path != "internal/discovery" || dep != yamlModule {
				t.Errorf("YAML decoding must stay offline in discovery: %s imports %s", path, dep)
			}
		case strings.HasPrefix(dep, modulePath+"/"):
			permitted := false
			for _, edge := range edges {
				if dep == modulePath+"/"+edge {
					permitted = true
					break
				}
			}
			if !permitted {
				t.Errorf("forbidden product import direction: %s imports %s", path, dep)
			}
		}
	}
}

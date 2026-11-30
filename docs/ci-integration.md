# Vintar Go development and CI

Use Go 1.26.0 or newer. `go test ./...` runs public CLI, artifact and schema
contract tests, package architecture checks, and local fixture tests. The
suite uses fixed test data and loopback services; it does not require
credentials, a deployed target, or Python.

```sh
gofmt -l cmd internal
go mod verify
go mod tidy -diff
go test -count=1 ./...
go vet ./...
CGO_ENABLED=1 go test -count=1 -race ./...
```

`gofmt -l` should print nothing. Race testing needs a supported Go host and
C compiler. Use `GO_ROOT` and `EXPECTED_GO_VERSION` to run the build and
test gate against an already verified Go installation:

```sh
EXPECTED_GO_VERSION=go1.27.4 bash scripts/check_go_foundation.sh
```

The foundation gate checks modules and contracts, builds twice in separate
caches for Linux amd64/arm64, macOS amd64/arm64 and Windows amd64 with CGO
disabled, compares the outputs, and runs product tests against the binary
on the native host.

## Full Linux amd64 CI

Run from a clean checkout with full Git history. The runner needs Bash,
Git, curl, tar, gzip, GNU coreutils, a C compiler, and access to the public Go
archives and modules, the Go vulnerability database, and the pinned Gitleaks
archive. `VINTAR_GO_ARCHIVE_DIR` may point at local copies of the pinned Go
archives; the runner always verifies their SHA-256 digests.

```sh
bash scripts/run_go_ci.sh
```

[The GitHub workflow](../.github/workflows/vintar-go-ci.yml) runs that same
gate. It checks Go 1.26.0 and 1.27.4, scans full Git history with Gitleaks,
tests scanner failure and redaction with synthetic data, runs the race
suite, and scans Go packages with pinned govulncheck. The workflow uses
read-only repository permissions and does not run on tags or publish
artifacts.

For a history scan alone, run `bash scripts/scan_git_history.sh`. Pass a
directory to scan an extracted candidate instead. `VINTAR_GITLEAKS_ARCHIVE`
may select a local copy of the pinned scanner archive; it is still verified.
Findings report commit IDs (for history scans), line numbers and rule IDs.
Matching text and filenames are withheld because either can carry secrets.

## Release boundary

Starting with v0.7.3, a final tagged release runs the full CI gate and then
publishes signed archives, checksums, a CycloneDX SBOM, and GitHub build
provenance. Tags containing the package adapters additionally publish signed
deb/rpm packages and a non-root linux/amd64 and linux/arm64 GHCR image with an
OCI SBOM and provenance. Cross-builds do not establish native-platform
acceptance; hosted native validation outside Linux/amd64 remains deferred. The
[distribution guide](distribution.md) records the installation and
verification paths and current target status.
The previous
[Python CI guide](https://github.com/natori-hrj/vintar/blob/v0.6.0/docs/ci-integration.md)
applies only to the historical release.

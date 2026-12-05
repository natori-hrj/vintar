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

## Running SQLi regression verification in CI

Run `vintar sqli verify` only against an isolated loopback service (such as an
ephemeral local container or loopback test server bound to `127.0.0.1` or
`[::1]`). Do not point CI jobs at production or public Internet targets.

### 1. Generate and commit reviewed cases offline

Generate GET/query Case Schema v2 files offline using the public CLI and a
versioned probe profile (for example `postgresql.string-quoted.v1`), then commit
the reviewed cases and manifest under version control:

```sh
vintar discover --spec openapi.json --output inventory.json
vintar discover --spec openapi.json --selection selection.toml --drafts-dir drafts
vintar review-draft --spec openapi.json --draft drafts/drafts.json --input-id <input-id> --answers answers.json --output review.json
vintar sqli generate \
  --spec openapi.json \
  --draft drafts/drafts.json \
  --answers answers.json \
  --review review.json \
  --config generation.toml \
  --output-dir cases/items-q
```

Case files and `generation.toml` are inert inputs and must never contain real
credentials or execution authority.

### 2. Pin versions, runtime policy, and synthetic credentials

- **Pin Vintar and actions**: install an exact Vintar release verified by its
  published SHA-256 checksum (see the [distribution guide](distribution.md)) and
  pin every GitHub Action to a full commit SHA.
- **Supply a closed runtime policy**: pass `VINTAR_RUNTIME_POLICY_FILE` (or
  `VINTAR_RUNTIME_POLICY_JSON`) containing exact per-case `GET` approvals bound
  to the loopback origin (`VINTAR_TARGET_ORIGIN=http://127.0.0.1:18080`) and
  explicit request, rate, timeout, response-size, and timing ceilings.
- **Inject synthetic credentials via CI secrets**: map an ephemeral test-only
  credential from your CI secret store to the environment variable named in the
  runtime policy (`env_var` / `credential_env_var`). Vintar never writes
  credentials or response bodies into reports or diagnostics.

Example loopback runtime policy (`runtime-policy.json`):

```json
{
  "schema_version": 1,
  "policy_type": "post_json_execution",
  "identities": [
    {
      "identity_id": "reviewed-user",
      "credential_kind": "api_key_header",
      "env_var": "VINTAR_TEST_API_KEY",
      "header_name": "X-Vintar-Test-Key"
    }
  ],
  "approvals": [
    {
      "case_id": "case-...",
      "identity_id": "reviewed-user",
      "credential_kind": "api_key_header",
      "credential_env_var": "VINTAR_TEST_API_KEY",
      "method": "GET",
      "path": "/items",
      "origin": "http://127.0.0.1:18080",
      "allowed_environment_classes": ["isolated_test"]
    }
  ],
  "limits": {
    "max_requests": 48,
    "max_requests_per_second": 2,
    "max_timeout_seconds": 5,
    "max_response_size": 65536,
    "max_time_execution_seconds": 60
  }
}
```

### 3. Exit codes and report artifact retention

`vintar sqli verify` writes a single JSON batch report conforming to
`schemas/regression-batch-report-v1.schema.json` to stdout and exits with:

- `0`: all executed cases matched `not_detected` (`status: "pass"`).
- `1`: at least one case failed its expectation (`status: "fail"`); `fail` takes
  precedence over `inconclusive` and `not_run` in mixed batches.
- `2`: preflight, usage, input, policy, or operational error before producing a
  batch report (stdout is empty; diagnostic is on stderr).
- `3`: no case failed (`fail == 0`), and at least one case was `inconclusive` or
  not run (`not_run > 0`), including conservative `boolean_candidate`,
  `dbms_error_disclosed`, `timing_pattern_matched`, or transport stops such as
  HTTP `302`/`429`/`503`.
- `130`: interrupted by signal.

Stage stdout in a temporary file, publish `sqli-report.json` only for exit
codes `0`, `1`, and `3`, and gate the `if: always()` upload on a step output
with a bounded `retention-days` value so failed and inconclusive runs remain
auditable without uploading empty or incomplete reports:

```yaml
- name: Run SQLi regression verification against isolated loopback target
  id: sqli_verify
  env:
    VINTAR_TARGET_ORIGIN: http://127.0.0.1:18080
    VINTAR_RUNTIME_POLICY_FILE: ci/runtime-policy.json
    VINTAR_TEST_API_KEY: ${{ secrets.VINTAR_LOOPBACK_TEST_API_KEY }}
  run: |
    rm -f sqli-report.json sqli-report.tmp.json
    set +e
    vintar sqli verify \
      --cases cases/items-q \
      --authorized \
      --max-requests 48 \
      --rps 2 \
      --timeout 5 \
      --time-deadline 60 > sqli-report.tmp.json
    status=$?
    set -e
    if [ "$status" -eq 0 ] || [ "$status" -eq 1 ] || [ "$status" -eq 3 ]; then
      mv sqli-report.tmp.json sqli-report.json
      echo "report_saved=true" >> "$GITHUB_OUTPUT"
    else
      rm -f sqli-report.tmp.json
    fi
    exit "$status"

- name: Upload SQLi batch report
  if: always() && steps.sqli_verify.outputs.report_saved == 'true'
  uses: actions/upload-artifact@<pinned-commit-sha>
  with:
    name: vintar-sqli-report
    path: sqli-report.json
    if-no-files-found: error
    retention-days: 14
```

## Running authorization regression verification in CI

Run `vintar authz verify` only against an isolated loopback service (such as an
ephemeral container or local test server bound to `127.0.0.1` or `[::1]`).
Authorization regression uses a separate policy (`authorization_execution`),
a separate report artifact (`schemas/authorization-report-v1.schema.json`), and
an independent CI job from SQLi verification.

### Security boundary for credential-bearing jobs

- **Protected environment only**: run credential-bearing authorization jobs only
  in a protected CI environment with reviewer approval or branch restrictions
  (for example post-merge on protected branches).
- **Never expose credentials to forks or untrusted PRs**: do not trigger
  credential-bearing jobs on `pull_request_target` or expose test credentials to
  untrusted pull requests.
- **Keep trusted policy outside untrusted checkouts**: supply
  `VINTAR_AUTHORIZATION_POLICY_JSON` (takes precedence) or
  `VINTAR_AUTHORIZATION_POLICY_FILE` from protected CI configuration, and inject
  only synthetic test credentials via CI secrets.

### Exit codes and report artifact retention

`vintar authz verify` writes one JSON report conforming to
`schemas/authorization-report-v1.schema.json` to stdout (with no response
bodies, headers, URLs, digests, or credentials) and exits with:

- `0`: all planned cases executed and every operation conformed (`status: "pass"`).
- `1`: at least one operation recorded a `violation` (`status: "fail"`); `fail`
  takes precedence over `inconclusive` and `not_run`.
- `2`: preflight, usage, input, policy, credential, or operational error before
  producing a report (stdout is empty; redacted diagnostic on stderr).
- `3`: no violations (`fail == 0`), and at least one case was `inconclusive`
  (including failed positive controls, HTML/media-type mismatches, parse/read
  failures, or 3xx/429/5xx responses) or `not_run`.
- `130`: interrupted by signal.

```yaml
- name: Run authorization regression verification against isolated loopback target
  id: authz_verify
  env:
    VINTAR_TARGET_ORIGIN: http://127.0.0.1:18080
    VINTAR_AUTHORIZATION_POLICY_FILE: /protected/authz-policy.json
    VINTAR_TEST_TOKEN_TENANT_A: ${{ secrets.VINTAR_SYNTH_TOKEN_TENANT_A }}
    VINTAR_TEST_TOKEN_TENANT_B: ${{ secrets.VINTAR_SYNTH_TOKEN_TENANT_B }}
  run: |
    rm -f authz-report.json authz-report.tmp.json
    set +e
    vintar authz verify \
      --cases authz-cases \
      --authorized > authz-report.tmp.json
    status=$?
    set -e
    if [ "$status" -eq 0 ] || [ "$status" -eq 1 ] || [ "$status" -eq 3 ]; then
      mv authz-report.tmp.json authz-report.json
      echo "report_saved=true" >> "$GITHUB_OUTPUT"
    else
      rm -f authz-report.tmp.json
    fi
    exit "$status"

- name: Upload authorization report
  if: always() && steps.authz_verify.outputs.report_saved == 'true'
  uses: actions/upload-artifact@<pinned-commit-sha>
  with:
    name: vintar-authz-report
    path: authz-report.json
    if-no-files-found: error
    retention-days: 14
```

## Release boundary

Starting with v0.7.3, a final tagged release runs the full CI gate and then
publishes signed archives, checksums, a CycloneDX SBOM, and GitHub build
provenance. Starting with v0.7.4, tags additionally publish signed deb/rpm
packages and a non-root linux/amd64 and linux/arm64 GHCR image with an OCI SBOM
and provenance. Cross-builds do not establish native-platform
acceptance; hosted native validation outside Linux/amd64 remains deferred. The
[distribution guide](distribution.md) records the installation and
verification paths and current target status.
The previous
[Python CI guide](https://github.com/natori-hrj/vintar/blob/v0.6.0/docs/ci-integration.md)
applies only to the historical release.

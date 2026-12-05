# Vintar

Vintar's Go implementation inventories local OpenAPI specifications and
produces offline review artifacts. It also includes a single-request HTTP
inspection command and shell completion generation.

**v0.7.0 was the first Go release.** The current v0.9.0 release is not a
drop-in replacement for
[the Python v0.6.0 release](https://github.com/natori-hrj/vintar/tree/v0.6.0).
`materialize-post-json-case` is unavailable (use `vintar sqli generate --inventory`
for reviewed POST JSON Case Schema v2 generation).

Install the released module with Go 1.26.0 or newer:

```sh
CGO_ENABLED=0 go install github.com/natori-hrj/vintar/cmd/vintar@v0.9.0
```

Vintar publishes checksum-verified binaries using the same GitHub Release
pattern as Trivy. Install the current release without a Go toolchain with:

```sh
curl -sfL https://raw.githubusercontent.com/natori-hrj/vintar/v0.9.0/contrib/install.sh \
  | sh -s -- -b ./bin v0.9.0
```

Use the same explicit tag for both the installer URL and the release argument in
automation. See the [distribution guide](docs/distribution.md)
for archive names, manual checksum and Sigstore verification, provenance, and
the current platform validation status.

Homebrew users can install from the official tap:

```sh
brew install natori-hrj/tap/vintar
```

Signed Debian and RPM packages and a multi-platform GHCR image are published
from the same verified build. See the
[distribution guide](docs/distribution.md#package-manager-installation) for
package commands and container verification.

## Build from a checkout

Use Go 1.26.0 or newer. The build and tests do not require Python or uv.
The binary installs to `GOBIN`, or to `bin` under `go env GOPATH` when
`GOBIN` is unset.

```sh
CGO_ENABLED=0 go install -trimpath ./cmd/vintar
vintar version
vintar --help
```

`vintar version` reports `Vintar v0.9.0`. To identify
the actual checkout used for a build, see the
[distribution guide](docs/distribution.md).

## Review a local OpenAPI specification

Run from a workspace that contains your local OpenAPI 3.0 or 3.1 file.
Use workspace-relative paths. The offline commands do not resolve external
references, follow links inside the workspace, or overwrite existing output.

```sh
vintar discover --spec openapi.yaml --output inventory.json
```

The inventory contains operation and parameter metadata. To export a draft
bundle, put the input IDs you selected into a TOML file:

```toml
version = 1
approved = ["INPUT_ID"]
```

```sh
vintar discover --spec openapi.yaml --selection selection.toml --drafts-dir drafts
vintar review-draft --spec openapi.yaml --draft drafts/drafts.json \
  --input-id "$INPUT_ID" --answers answers.json --output review.json
```

Substitute an exact ID from the inventory in the selection file and set
`INPUT_ID` to that same value. `answers.json` contains the reviewed values for
the inputs required by the selected operation; use synthetic, non-secret
values. For an operation with one query input named `q`, for example:

```json
{"version":1,"expected_verdict":"not_detected","parameters":{"q":{"value":"sample"}}}
```

`drafts/drafts.json` is published as one bundle. If the spec changes, regenerate
the inventory and bundle at new paths. A draft or review artifact does not
authorize execution. See the [published JSON Schemas](docs/migration/v0.7.0-go-native-redesign.md#公開-json-schema)
for the three artifact formats, versions, and provenance.

`inventory-post-json` and `review-post-json` remain available as offline
commands. Use their `--help` for flags. Compatibility remediation for these
commands is suspended, and older artifacts are not guaranteed to be accepted.

## Evaluate saved observations offline

```sh
vintar verify --cases cases --observations saved.json --authorized
```

Both paths are relative to the workspace. `--cases` selects one TOML file or
the `.toml` files directly inside a directory. The observation file is a JSON
object with `schema_version: 1` and `cases`, an array with one entry per
selected case. Each entry has `case_id`, `case_sha256` (lowercase hex SHA-256
of the exact TOML file bytes), and exactly one non-null `boolean`, `time`, or
`error` object matching the case's check. The per-check objects use the
case-sensitive JSON fields of [`decision.BooleanInput`, `decision.TimeInput`,
and `decision.ErrorInput`](internal/decision/types.go): explicit JSON tags
where defined, and Go field names elsewhere. Record `RequestCount` for Boolean
and Time inputs. Include every field of each Boolean observation, recorded
confirmation, and completed timing predicate object, even when its value is
zero or false. An Error response must record `StatusCode`, `Truncated`, and
`Matches`; use an explicit empty array if no signature matched, rather than
omitting `Matches` or using `null`. A recorded terminal failure has no response
to assess.
Saved observations are limited to 1 MiB. The sum of the selected case budgets
must fit the default ceiling of 48 requests and any lower v2 policy ceiling.

Set the trusted `VINTAR_TARGET_ORIGIN` to the origin declared by the selected
cases. Case v1 also requires a matching trusted `VINTAR_ALLOWED_ORIGIN`;
case v2 requires matching approvals in `VINTAR_RUNTIME_POLICY_JSON` or
`VINTAR_RUNTIME_POLICY_FILE` (inline takes precedence). `verify` does not
resolve credentials or make requests. It emits one batch v1 JSON report on
stdout and an evidence notice on stderr. The observations are operator-supplied,
not authenticated measurements; the case hash binds them to case bytes and
does not establish how the observations were obtained. Exit codes are `0` for
pass, `1` for fail, `3` for inconclusive, `2` for a rejected input or I/O
failure, and `130` for interruption.

## Generate reviewed SQLi cases offline

`vintar sqli generate` consumes the current OpenAPI specification, reviewed
discovery artifacts (`--draft` + `review-draft` for GET/query, or `--inventory` +
`review-post-json` for POST JSON), answers, and a version 1 generation config to
publish a complete directory of executable Case Schema v2 files plus
`manifest-v1.json`:

```sh
# GET/query
vintar sqli generate \
  --spec openapi.yaml \
  --draft drafts/drafts.json \
  --answers answers.json \
  --review review.json \
  --config generation.toml \
  --output-dir cases

# POST JSON (no_side_effect in isolated_test only)
vintar sqli generate \
  --spec openapi.yaml \
  --inventory post-inventory.json \
  --answers post-answers.json \
  --review post-review.json \
  --config post-generation.toml \
  --output-dir post-cases
```

Boolean (`sqli.boolean`), Error (`sqli.error`), and Time (`sqli.time`) checks
are selected explicitly in `--config` alongside a versioned probe profile (see
[probe profiles](docs/sqli-probe-profiles.md) and, for GET/query `input_id`
configs, the [GET/query generation contract](docs/sqli-get-query-generation-contract.md)).
POST JSON configs use `candidate_id` (from `review-post-json`), require
`environment_class = "isolated_test"`, an explicit `expected_verdict`, and
`injection.mode = "replace"`:

```toml
config_version = 1
candidate_id = "post-json-candidate-..."
identity_id = "reviewed-user"
environment_class = "isolated_test"
expected_verdict = "not_detected"
profile = "postgresql.string-quoted.v1"
checks = ["sqli.boolean", "sqli.error", "sqli.time"]

[target]
url = "http://127.0.0.1:8080/items/search"
allowed_origin = "http://127.0.0.1:8080"

[injection]
mode = "replace"

[review]
side_effect = "no_side_effect"
side_effect_confirmed = true
synthetic_non_secret_values_confirmed = true
```

All paths must be
workspace-relative and link-free. Existing identical output directories are
reused; different existing directories (including empty directories) and unsafe
links are never overwritten. Generation is strictly offline: it performs no
network access, credential resolution, runtime-policy loading, or implicit
execution.

On success, stdout receives one compact JSON summary
(`report_type: "sqli_case_generation_summary"`) and stderr stays empty.
Diagnostics are written only to stderr without echoing supplied values or
paths. Exit codes are `0` for success, `2` for rejected usage/input,
conflicting output, or I/O failure (`Error: usage:`, `Error: input:`, or
`Error: operation:`), and `130` for interruption (`Error: interrupted:`).

## Execute reviewed SQLi cases against loopback

`sqli verify` is the active verification entry point for an explicitly
authorized service on an exact IPv4 or IPv6 loopback origin. It accepts only
executable reviewed Case Schema v2 cases. Every case must bind to the target
and to an approval in the trusted runtime policy; all selected cases and
approvals are validated before the first credential is resolved.

```sh
export VINTAR_TARGET_ORIGIN=http://127.0.0.1:8080
export VINTAR_RUNTIME_POLICY_FILE=runtime-policy.json
vintar sqli verify --cases cases --authorized
```

The policy names the environment variables from which credentials are read;
do not put credential values in cases, policies, command arguments, or output
files. The command applies aggregate request, rate, timeout, timing-deadline,
and response-size limits, and writes a batch v1 JSON report. It rejects
non-loopback targets. Run `vintar sqli verify --help` for the adjustable limits.

## Execute reviewed authorization cases against loopback

`authz verify` executes reviewed Authorization Case v1 GET matrices against an
explicitly authorized service on an exact IPv4 or IPv6 loopback origin using
isolated per-identity HTTP clients, cookie jars, and transports.

```sh
export VINTAR_TARGET_ORIGIN=http://127.0.0.1:8080
export VINTAR_AUTHORIZATION_POLICY_FILE=authz-policy.json
vintar authz verify --cases authz-cases --authorized
```

`VINTAR_AUTHORIZATION_POLICY_JSON` takes precedence over
`VINTAR_AUTHORIZATION_POLICY_FILE` when both are set. Every case and operation
is validated against the trusted policy before any credential is resolved or any
request is sent. On completion, stdout receives one Authorization Report v1 JSON
document (`schemas/authorization-report-v1.schema.json`) containing only
aliases, verdicts, closed reason codes, bounded assertion IDs, and counts—never
response bodies, headers, URLs, digests, or credentials. Exit codes match
`sqli verify` (`0` pass, `1` violation, `2` preflight/usage/policy/operational
error with empty stdout, `3` inconclusive/not run, `130` interrupted). See the
[authorization regression contract](docs/authorization-regression.md) and
[Go CI guide](docs/ci-integration.md).

## Materialize a reviewed case offline

`materialize-case` consumes the current spec, draft bundle, answers, and
`review-draft` output together with an explicit TOML config. It revalidates the
complete review chain and writes an inert Case Schema v1 TOML file without
performing network access. Run `vintar materialize-case --help` for the required
paths. Existing identical output is reused; different existing content is not
overwritten. If a concurrent publication is still finishing, retry once it
has completed.

For executable Case Schema v2 GET/query cases, use `vintar sqli generate`
governed by the
[offline generation contract](docs/sqli-get-query-generation-contract.md);
`materialize-case` continues to emit only Case Schema v1.

## Inspect one HTTP response

`vintar http send --help` shows the supported options. Put flags before the
uppercase method and absolute URL. `http send` performs one request without
proxy use, redirects, or retries; it does not read runtime policy or
automatically apply credentials.

```sh
vintar http send --timeout 500ms GET http://127.0.0.1:8080/health
```

For completions, run `vintar completion bash` (or `zsh`, `fish`, `powershell`).
Redirect the output to a file and load it in the chosen shell. The command
does not edit shell configuration.

## Develop and verify

```sh
go mod verify
go mod tidy -diff
go test ./...
go vet ./...
CGO_ENABLED=1 go test -race ./...
```

Format changed Go files with `gofmt`. The race detector requires a supported
host and C compiler; product binaries build with CGO disabled. See the
[Go CI guide](docs/ci-integration.md) for the pinned toolchains, platform
targets, secret scanning and vulnerability checks.

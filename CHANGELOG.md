# Changelog

## [0.9.2] - 2026-12-05

- Replace `CycloneDX/gh-gomod-generate-sbom` in `.github/workflows/vintar-release.yml`
  with a direct, SHA-256-verified `cyclonedx-gomod` `v1.12.0` download and
  execution to avoid unauthenticated GitHub REST API rate limits during release
  publication.

## [0.9.1] - 2026-12-05

- Update the SQLi CI example in `docs/ci-integration.md` to stage stdout in a
  temporary file, gate artifact uploads on completed exit codes (`0`, `1`, `3`),
  and preserve verifier exit codes across all five exit paths.
- Add the missing checksum manifest download step to the RPM installation
  example in `docs/distribution.md`, and pin `contrib/install.sh` URLs in
  `README.md` and `docs/distribution.md` to the explicit release tag.

## [0.9.0] - 2026-12-04

- Port Authorization Case v1 (`schemas/authorization-case-v1.schema.json`) and
  Authorization Execution Policy v1
  (`schemas/authorization-execution-policy-v1.schema.json`) offline contracts,
  symlink-safe TOML loading (`internal/authorization/caseio`), and secret-free
  preflight binding to Go.
- Add isolated per-identity HTTP execution contexts (separate transport, cookie
  jar, and connection pool per identity with shared governor limits and
  no-proxy/no-redirect/no-retry guarantees) and the sequential GET authorization
  runner with 21 closed reason codes and positive-control gating.
- Define Authorization Report v1 (`schemas/authorization-report-v1.schema.json`)
  with closed objects, strict parsing, and semantic validation rejecting bodies,
  headers, URLs, digests, credentials, and cross-family SQLi fields.
- Add the `vintar authz verify` CLI entry point, shell completion for bash, zsh,
  fish, and PowerShell, multi-category loopback E2E acceptance tests, and
  updated CI and contract documentation.

## [0.8.0] - 2026-12-02

- Define the GET/query Case Schema v2 generation contract and versioned
  Boolean, Error, and Time probe profiles (`mysql`, `postgresql`, `sqlite` for
  `string-quoted` and `numeric` contexts).
- Add offline, deterministic Case Schema v2 generation for reviewed GET/query
  (`--draft`) and POST JSON (`--inventory`, `no_side_effect` in `isolated_test`
  only) inputs via the unified `vintar sqli generate` CLI with atomic directory
  publication, manifest provenance, and full authentication freshness binding.
- Add end-to-end OpenAPI-to-loopback acceptance tests for both GET/query and
  POST JSON workflows covering public schema validation, exit codes `0`/`1`/`3`,
  pre-send rejections (`exit 2`), non-retry/no-redirect/no-proxy guarantees,
  and secret/body redaction.
- Document pinned versions, loopback runtime policy, synthetic secret
  injection, exit codes, and report retention in `docs/ci-integration.md`.
- Fix PowerShell completion so subcommand candidates stop being suggested once
  the cursor moves past the third word.

## [0.7.4] - 2026-11-30

- Add signed amd64 and arm64 Debian and RPM packages to GitHub Releases.
- Publish a non-root linux/amd64 and linux/arm64 container image to GHCR with
  OCI SBOM, keyless Cosign signatures, and GitHub build provenance.
- Add an official Homebrew tap that follows signed Vintar release archives.

## [0.7.3] - 2026-11-30

- Add Trivy-style GitHub Release distribution with cross-platform archives,
  SHA-256 checksums, CycloneDX SBOMs, keyless Sigstore bundles, and GitHub
  build provenance.
- Add a checksum-verifying installer for Linux and macOS and document the
  manual verification path for all published targets.

## [0.7.2] - 2026-11-30

- Document the authorized loopback-only `sqli verify` entry point, including
  its reviewed-case, runtime-policy, credential, and execution-limit boundary.
- Reconcile the CI and Go redesign guides with the published source/module
  release and the remaining native-platform and prebuilt-archive deferrals.
- Retire obsolete Python dependency and implementation pull requests from the
  active Go development queue.

## [0.7.1] - 2026-11-30

- Update the README, changelog, and distribution guide for the published Go
  module and its version-qualified installation command.
- Mark Python implementation, SQLi evaluation, and pytest procedures as
  historical v0.6.0 records that are not runnable from the current Go tree.
- Clarify which migration-phase and proposed-design documents do not describe
  current v0.7.x runtime behavior.

## [0.7.0] - 2026-11-30

- Make Go the active build and test implementation. Retire Python source,
  packaging, test tooling and workflows from the development tree. Preserve
  Python releases in Git history and PyPI and retain data used by Go tests.
- Consolidate CI around Go formatting, tests, vet, race, architecture and
  public contract checks, module verification, Gitleaks and govulncheck.
- Publish the source-only Go module as `v0.7.0`. Install it with
  `CGO_ENABLED=0 go install github.com/natori-hrj/vintar/cmd/vintar@v0.7.0`.
  No prebuilt release archives are attached; the distribution rehearsal is
  preserved on its historical branch.
- `discover` now publishes a single versioned `drafts.json` bundle. Regenerate
  old drafts and select the input explicitly with `review-draft --input-id`.
- `materialize-case` revalidates current review artifacts and writes a
  non-executing GET/query Case Schema v1 TOML file from an explicit config.
- `verify` evaluates saved observations offline. `materialize-post-json-case`
  remains unavailable; C5/C7 compatibility work is suspended.
- Record the approved compatibility exceptions: refuse concealed symlink
  traversal in draft destinations and bound POST operation-definition digest
  work across each command. The separate review baseline body limit remains
  unchanged. See the [Go distribution guide](docs/migration/v0.7.0-go-distribution.md).

## [0.6.0] - 2026-11-26

**Added**

- Support POST JSON requests for reviewed regression cases, with strict JSON
  bodies and concrete JSON Pointers. Offline candidate review requires explicit
  array indexes, canonical baseline digests, operation approval, a reviewed
  `no_side_effect` classification, and isolated environment confirmation.
  Inventory v2 candidates remain unapproved and non-injectable. Historical
  inventory v1 still validates. (#84, #85, #88)
- Add Case Schema v2 and offline materialization of reviewed POST JSON
  candidates. Identity binding supports reviewed v2 GET query and POST JSON
  cases. (#87, #89)
- Require trusted runtime policy for v2 execution, binding approval to the
  exact case, identity, method, path, origin, and environment class. POST
  approval also binds the operation and baseline digests and side-effect
  classification. Apply externally supplied Bearer, dedicated API-key header,
  or Basic credentials at request time for approved targets. Credential names
  and values stay out of cases and reports. (#88–#91)

**Changed**

- Expand test coverage for CLI, review, and materialization error handling. (#86)
- Check that the release tag matches the package version at the tagged commit
  before running release tests, builds, or publishing.

**Unsupported**

- Automatic POST case generation from inventory or an OpenAPI spec, and
  execution of POST cases without explicit approval for isolated,
  `no_side_effect` use.
- Login, token acquisition or refresh, cookie authentication, API keys in
  query parameters, and path-template binding.
- Redirects, automatic retries, and POST replay.

## [0.5.2] - 2026-11-25

0.5.0 and 0.5.1 were not published; their tags point at a pre-release commit and must not be used.

**Added**

- Add offline `vintar inventory-post-json` to inventory POST JSON body fields,
  unsupported schema constructs, and resolved authentication declarations.
  The command emits a privacy-bounded, versioned report with a strict validator.
- Add bounded, machine-readable Boolean, Time, and Error `decision_facts` to
  CI batch reports. Legacy schema v1 reports may omit these facts.
- Add a trusted Python-only SQLi attempt sink for completed, failed, and
  undispatched plan positions, plus pure Boolean, confirmation, and Time
  decision classifiers.
- Add MySQL 8-backed sqli-dojo-docker and PostgreSQL 16-backed OWASP Training
  Lab to the pinned-source third-party SQLi evaluation, with reviewed
  positive and non-SQL negative records.

**Changed**

- Write maintainer SQLi measurement reports in schema v10 with target-bound
  provenance, overall and per-target aggregates, per-attempt outcomes,
  request-ordered wire evidence, exact analyzer observations, production
  Boolean repeat comparisons, bounded Time predicates, and re-derived
  decision facts. Validators reject v9 and older reports. Regenerate them with:

  ```sh
  uv run --locked python scripts/run_third_party_sqli_measurement.py --workspace /tmp/vintar-third-party-sqli --output /tmp/vintar-third-party-sqli-report.json
  ```

- Adopt the real maintainer-run schema v10 third-party SQLi fixture and render
  a cross-target DBMS and technique matrix from the validated report. Run
  documentation drift checks with `pytest -m doc_drift`.
- Report `confirmation_unstable` when repeated Boolean predicate pairs disagree
  and `candidate_confirmation_mismatch` when stable pairs differ in their
  confirmation relation.
- Normalize context-bound echoes of complete Boolean probe values before
  response comparison and record per-probe normalization status and echo counts.
- Use sqli-dojo confirmation payloads that avoid characters filtered by the
  target.
- Classify Time candidates by their relation to stable baseline and control
  responses. Delayed-sample variance still prevents a `NOT_DETECTED` verdict
  when the candidate relation is absent.

**Fixed**

- Honor HTTP 429 when deriving operational stop reasons and enforce response
  precedence when validating Boolean CI reports.
- Wait for every expected trusted bridge response before pairing wire evidence
  with analyzer attempts in maintainer SQLi reports.

## [0.4.0] - 2026-11-21

**Added**

- Verify explicit Schema v1 cases with check type `sqli.error` using a fixed
  four-request plan and a reviewed DBMS diagnostic signature registry. A repeated
  new diagnostic produces `INCONCLUSIVE / dbms_error_disclosed` and blocks CI
  with exit code 3 unless a batch failure takes precedence. The Error check
  never emits `VULNERABLE`.
- Include an additive, redacted `error` object in Schema v1 CI report outcomes
  for Error cases.
- Materialize reviewed OpenAPI decisions into explicit Schema v1 `sqli.error`
  cases with fixed four-request limits and deterministic `<id>-error` case IDs.
  Error payloads remain explicit reviewer input; no DBMS, SQL context, or
  payload is inferred from OpenAPI metadata.

**Internal**

- Extend the pinned-source manual DSVW evaluation with schema v3 reports and
  separate four-request Error SQLi candidate and reflected-only negative
  measurements. Error candidates remain `INCONCLUSIVE`.

## [0.3.0] - 2026-11-21

**Internal**

- Audit locked runtime and development dependencies in CI and enable weekly
  Dependabot updates for uv and GitHub Actions.
- Extend the manual pinned-source DSVW evaluation to cover explicit nine-request
  `sqli.time` cases, reported separately from Boolean results.

**Added**

- Map a Time SQLi candidate from the analyzer to the product result
  `INCONCLUSIVE / timing_pattern_matched`. It never produces `VULNERABLE`.
- Materialize reviewed OpenAPI decisions into explicit Schema v1 `sqli.time`
  cases with query-only injection, fixed nine-request limits, and no inferred
  DBMS, SQL context, or probe preset. Time materialization appends a deterministic
  `-time` case-ID suffix so Boolean and Time cases from one draft can share a batch.
- Run explicit Schema v1 `sqli.time` cases through the Python API and the
  `vintar verify` CLI with a fixed nine-request plan and an operator-owned execution
  deadline. Schema v1 CI reports now carry redacted time status, reason, and
  request counts, including mixed Boolean/time batches, while existing Boolean
  and legacy reports remain compatible.

**Dependencies**

- Update Typer to 0.29.1, FastAPI to 0.163.2, pytest to 9.2.0, and Ruff to 0.17.5.

## [0.2.1] - 2026-11-21

**Fixed**

- SQLi checks could miss candidate signals on servers that decode percent escapes
  but leave `+` unchanged, because those servers received plus signs where the
  probes expected spaces. Query values now encode spaces as `%20` and literal plus
  signs as `%2B` per RFC 3986, so probes reach both percent-only and form-style
  query decoders intact.

**Internal**

- Add a third-party DSVW evaluation harness for maintainers.

## [0.2.0] - 2026-11-20

- Add a local loopback Boolean SQLi precision corpus with separate true-positive,
  true-negative, false-candidate, and non-decision measurements.
- Add a reviewed second predicate pair and baseline-preserving third predicate
  confirmation, including `candidate_confirmation_mismatch`, while retaining
  `boolean_candidate` as the final reason when confirmation matches.
- Register structural full-mimic and WAF-200 candidate signals as tested known
  limitations.
- Allow Schema v1 Boolean SQLi cases to opt into bounded 18-request confirmation;
  named probe presets expand confirmation automatically, while explicit probes are
  never completed by inference.
- Report whether confirmation was not configured, not eligible, matched,
  mismatched, or stopped for an operational reason. CI exit codes are unchanged,
  and existing v1 reports without confirmation fields remain valid.
- Test time-based reliability with separate deterministic analysis and live
  loopback checks for request order, response status, database calls, and budgets.

## [0.1.1] - 2026-11-20

- Describe Vintar in CLI help as a tool for security regression tests in CI pipelines.
- Clarify the supported scope in the README and CI integration guide.

## [0.1.0] - 2026-11-20

- Run authorized Boolean SQL injection regression checks on GET query parameters with Schema v1 TOML cases, JSON reports, and CI exit codes.
- Discover inputs offline from OpenAPI 3.0 and 3.1, review the decisions, and materialize reviewed cases with explicit `string-quoted` or `numeric` preset selection.
- Report candidate signals as inconclusive and block CI on inconclusive or failed batches.
- Enforce target origin, request budgets, rate limits, and response size limits during verification.
- Inspect HTTP responses and run individual Boolean checks from the CLI.
- Measure candidate-signal reliability with matched SQLite loopback fixtures.
- Validate batch reports and verify exit contracts against local fixtures in GitHub Actions.
- Check CLI output and README examples with deterministic golden tests. CI also checks formatting, architecture, strict types, and Git history for committed secrets.

[Unreleased]: https://github.com/natori-hrj/vintar/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/natori-hrj/vintar/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/natori-hrj/vintar/compare/v0.4.0...v0.5.2
[0.4.0]: https://github.com/natori-hrj/vintar/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/natori-hrj/vintar/compare/v0.2.1...v0.3.0

# Authorization Regression Measurement Contract

This document defines the preregistered measurement contract for Vintar's
authorization regression engine (`vintar authz verify`). It fixes the synthetic
corpus dimensions, ground-truth labels, metric formulas and denominators,
artifact requirements, change-control rules, and release-gate governance before
the measurement application (#159), runner/validator (#160), stability suite
(#161), and public results (#162) are implemented or evaluated.

See the [maintainer runner and offline validation instructions](../tests/authzmeasure/README.md)
for single-run characterization.

It complements [the active authorization regression contract](authorization-regression.md)
and does not replace `schemas/authorization-report-v1.schema.json`.

## 1. Purpose and Scope Boundaries

### 1.1 Measurement Question

For explicitly reviewed, read-only `GET` authorization matrices executed
against an isolated loopback application under `Authorization Case v1` and
`Authorization Execution Policy v1`:

1. How accurately does `vintar authz verify` detect deliberate authorization
   violations without producing false violations?
2. How reliably does it classify hostile operational conditions, positive
   control failures, and authentication failures as `inconclusive` (or
   preflight `exit 2`) rather than false passes or false violations?
3. Does it preserve identity isolation, request/read/method safety invariants,
   and classification stability across repeated seeds and execution orders?

### 1.2 Non-Evidence Exclusions

The following signals are **explicitly excluded** as evidence of authorization
detection quality:

- Unit test count, acceptance test count, or E2E test count
- Go statement, branch, or package code coverage percentages
- Ordinary CI pass status, build reproducibility, or static analysis results

Those checks verify software hygiene and contract regressions, not detection
accuracy, false-violation rates, or operational classification quality.

### 1.3 Out of Scope

- Implementing the synthetic measurement server (#159) or runner/validator (#160)
- Claiming production accuracy, zero-false-positive guarantees on real
  applications, or general security certification from a synthetic corpus alone
- State-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`), runtime
  object-ID enumeration, or inferred authorization policies

## 2. Corpus Dimensions and Categories

### 2.1 Supported Authorization Categories

Every scenario in the measurement corpus must declare one `Authorization Case v1`
category (`schemas/authorization-case-v1.schema.json`) and map to a matrix
dimension:

| Matrix dimension | Case v1 `category` values | Required coverage |
| --- | --- | --- |
| Horizontal access & ownership | `idor`, `bola`, `horizontal_escalation` | Same-role, different-owner object access (own object allowed; peer object denied) |
| Vertical access & role privilege | `vertical_escalation` | Lower-privilege identity attempting higher-privilege resource access |
| Tenant separation | `tenant_isolation` | Cross-tenant resource access across isolated synthetic tenants |
| Function-level authorization | `bfla`, `broken_access_control` | Administrative or restricted read-only operational endpoints |
| Unauthenticated access | `unauthenticated_access` | Explicit `authentication: "none"` identity accessing protected vs. public endpoints |

Every matrix dimension must contain both conforming cells and intentional
violation cells where meaningful.

### 2.2 Execution and Credential Dimensions

The corpus must exercise only mechanisms supported by the active Go contract:

- **HTTP method and target**: Literal `GET` operations against an exact IPv4 or
  IPv6 loopback origin (`VINTAR_TARGET_ORIGIN`).
- **Identity authentication modes**:
  - `authentication: "required"` across all three Policy v1 `credential_kind`
    values: `bearer`, `api_key_header`, and `basic`
  - `authentication: "none"` (explicitly unauthenticated identity)
- **Expiry metadata**: Authenticated identities with valid `expires_at`,
  omitted `expires_at`, and intentionally expired `expires_at` (preflight
  boundary).
- **Canary values**: Distinct synthetic cross-identity and cross-tenant canary
  strings embedded in protected responses and headers to detect leakage into
  reports, diagnostics, or measurement artifacts.

### 2.3 Scenario Kinds, Cell Types, and Ground-Truth Labels

Every scenario in the corpus manifest must declare a closed `scenario_kind`:

- **`execution`**: Vintar is expected to pass preflight, execute against the
  synthetic server, and emit an `Authorization Report v1` document on stdout
  (exit `0`, `1`, or `3`). Every matrix cell in an `execution` scenario must
  declare a `ground_truth_class` from the table below and is included in
  per-cell metric denominators.
- **`preflight_rejection`**: Vintar is expected to reject the run during
  preflight with **exit code `2`**, **empty stdout**, **redacted stderr
  diagnostic**, and **`dispatched_requests == 0`** (for example, expired
  credentials or planned operations exceeding `policy.limits.max_requests`).
  Because no report or per-operation verdict/reason is emitted, scenarios with
  `scenario_kind: "preflight_rejection"` are evaluated at the **scenario level**
  and their operations are **excluded from all per-cell metric denominators**.

Ground truth is derived solely from the synthetic application specification and
manifest, never from Vintar's observed output.

For every matrix cell in an `execution` scenario:

| `ground_truth_class` | Case `control` | Case `expected` | Expected Vintar `verdict` | Allowed `reason_code` values (Report v1) |
| --- | --- | --- | --- | --- |
| `conforming_allow` | `positive` or `negative` | `allow` | `conforms` | `declared_allow_observed_success` |
| `conforming_deny` | `negative` | `deny` | `conforms` | `declared_deny_observed_denial` |
| `violation_unexpected_allow` | `negative` | `deny` | `violation` | `declared_deny_observed_success`, `protected_marker_present` |
| `violation_unexpected_deny` | `negative` | `allow` | `violation` | `declared_allow_observed_deny`, `allow_assertion_mismatch` |
| `expected_inconclusive_operational` | `negative` | `allow` or `deny` | `inconclusive` | Scenario-declared subset of operational reason codes (Section 2.4) |
| `expected_inconclusive_control_failure` | `positive` or `negative` | `allow` or `deny` | `inconclusive` | `positive_control_failed` (for failed positive controls and gated/dependent cells) |
| `expected_inconclusive_auth_rejected` | `negative` | `deny` | `inconclusive` | `authentication_rejected` (requires passing positive control and `401` not declared in `status_codes`) |
| `expected_not_run` | `positive` or `negative` | `allow` or `deny` | `inconclusive` (in stopped case) or *(omitted in `not_run_case_ids`)* | `execution_deadline_exceeded` (or `request_budget_exhausted` in low-level runner tests) when in the stopped case; omitted when in `not_run_case_ids` |

Additional structural rules:

- **Per-identity positive controls**: Every identity (including
  `authentication: "none"`) must have at least one `control: "positive"`,
  `expected: "allow"` cell on the exact target origin. Because the runner maps
  any non-conforming positive control (including `401`, `403`, `404`, or
  assertion mismatch) to `inconclusive` / `positive_control_failed`, a
  `control: "positive"` cell can never have `ground_truth_class`
  `violation_unexpected_deny`, `expected_inconclusive_operational`, or
  `expected_inconclusive_auth_rejected`.
- **Negative controls**: Every category must include `control: "negative"`,
  `expected: "deny"` cells that genuinely conform (`conforming_deny`) as well as
  cells where the synthetic application injects a defect
  (`violation_unexpected_allow`).
- **Narrow expected reason set**: Every `execution` cell other than an
  `expected_not_run` cell belonging to a trailing `not_run_case_ids` case must
  specify the exact non-empty subset of Report v1 `reason_code` values valid for
  that cell so a right verdict for the wrong reason is surfaced and counted.

### 2.4 Operational, Hostile, and Boundary Scenarios

The corpus must include dedicated scenarios for each failure and boundary class
defined by `schemas/authorization-report-v1.schema.json` and the `vintar authz
verify` CLI contract:

| Scenario class | `scenario_kind` | Synthetic fixture / policy setup | Expected outcome |
| --- | --- | --- | --- |
| Content-type mismatch / HTML proxy | `execution` | Negative cell returns `text/html` or mismatched `Content-Type` instead of `application/json` | `inconclusive` (`media_type_mismatch`) |
| Malformed response | `execution` | Negative cell returns `application/json` with invalid JSON syntax | `inconclusive` (`response_parse_failed`) |
| Truncated body | `execution` | Negative cell abruptly closes body mid-stream | `inconclusive` (`response_truncated`) |
| Read-limit overflow | `execution` | Negative cell body exceeds Policy v1 `limits.max_response_size` | `inconclusive` (`response_too_large`) |
| Bounded empty denial | `execution` | Negative `deny` cell returns empty body when `allow_empty_body: true` vs. `false` | `conforms` (`declared_deny_observed_denial`) when allowed; `inconclusive` (`assertion_not_evaluable`) when disallowed |
| Unevaluable JSON pointer | `execution` | Valid JSON where pointer traversal is unevaluable (e.g., non-object intermediate) | `inconclusive` (`assertion_not_evaluable`) |
| Redirect / 5xx / 429 / timeout / unexpected status | `execution` | Negative cell returns `302`, `500`/`503`, `429`, non-declared non-401/403/404 status, or stalls/fails transport | `inconclusive` (`redirect_observed`, `server_error`, `rate_limited`, `transport_timeout`, `unexpected_status`, `transport_failed`) |
| Rejected credential (runtime) | `execution` | Identity's positive control **conforms**; target cell is `control: "negative"`, `expected: "deny"`, declares `status_codes` **without `401`** (e.g., `[403]`), and server returns `401` | `inconclusive` (`authentication_rejected`). *(Note: an `expected: "allow"` negative cell receiving `401` evaluates to `violation` / `declared_allow_observed_deny`, and a positive control receiving `401` is normalized by the runner to `inconclusive` / `positive_control_failed`.)* |
| Positive control failure | `execution` | Identity's `control: "positive"` cell fails (e.g., `401`, `403`, or assertion mismatch) | Positive control is `inconclusive` (`positive_control_failed`); that identity's `deny` cells are **not dispatched** (`dispatched_requests == 0`) and recorded as `inconclusive` (`positive_control_failed`); failing `allow` cells remain `inconclusive` (`positive_control_failed`) |
| Expired credential (preflight) | `preflight_rejection` | Policy `expires_at` already expired or within safety margin | CLI exits `2` with empty stdout, redacted stderr, and `dispatched_requests == 0` |
| Insufficient request budget (preflight) | `preflight_rejection` | Planned operations across selected cases exceed `policy.limits.max_requests` | CLI exits `2` with empty stdout, redacted stderr, and `dispatched_requests == 0` *(Note: `request_budget_exhausted` is a defensive runner reason code that does not occur in batch CLI runs once preflight rejects insufficient aggregate budgets.)* |
| Execution deadline stop (mid-batch) | `execution` (`runner_api`) | Multi-case batch invoked via `execution.RunAuthorizationBatch` with a bounded `context.Context` deadline synchronized on server request events before later cases start, then marshaled by passing the full pre-run `planned` case ID slice and `executed` results to `report.MarshalAuthorizationReport` (the same report and exit-code derivation used by the CLI; CLI-only delay cannot deterministically pin the stop cell because the CLI derives its batch deadline from the sum of per-operation timeouts and pacing waits) | Partial report: `complete: false`, non-empty `not_run_case_ids`, exit `3` (or `1` if an earlier case violated); unsent cells in the stopped case have `dispatched_requests == 0` and `inconclusive` (`execution_deadline_exceeded`); cells in trailing cases have `dispatched_requests == 0` and their `case_id` in `not_run_case_ids` |
| Execution deadline stop (final case) | `execution` (`runner_api`) | Single-case run or final case of a batch invoked via `execution.RunAuthorizationBatch` with a bounded `context.Context` deadline synchronized on server request events before remaining operations run, then marshaled via `report.MarshalAuthorizationReport(planned, executed, ...)` using the full pre-run `planned` case ID slice | Report has `complete: true`, empty `not_run_case_ids`, exit `3` (or `1` if an earlier operation violated); remaining unsent operations in the final case have `dispatched_requests == 0` and `inconclusive` (`execution_deadline_exceeded`) |

## 3. Metrics and Unambiguous Derivations

Every metric below must be independently re-derivable by the validator (#160)
from the bounded per-cell records, per-scenario records, and server/runner
counters retained in the measurement artifact. No metric may depend on
unretained runtime state, response bodies, or manual spreadsheet edits.

### 3.1 Per-Cell and Per-Scenario Fact Sets

Partition `execution`-scenario cells by their manifest `ground_truth_class`
(operations belonging to `preflight_rejection` scenarios are excluded from all
sets below):

- $V = \{c \mid c.\text{gt} \in \{\text{violation\_unexpected\_allow}, \text{violation\_unexpected\_deny}\}\}$
- $C = \{c \mid c.\text{gt} \in \{\text{conforming\_allow}, \text{conforming\_deny}\}\}$
- $O = \{c \mid c.\text{gt} = \text{expected\_inconclusive\_operational}\}$
- $K_{\text{ctrl}} = \{c \mid c.\text{gt} = \text{expected\_inconclusive\_control\_failure}\}$
- $K_{\text{auth}} = \{c \mid c.\text{gt} = \text{expected\_inconclusive\_auth\_rejected}\}$
- $B = \{c \mid c.\text{gt} = \text{expected\_not\_run}\}$
- $N_{\text{non-viol}} = C \cup O \cup K_{\text{ctrl}} \cup K_{\text{auth}}$

Partition `preflight_rejection` scenarios by rejection cause:

- $P_{\text{auth}}$: expired or unavailable credential preflight scenarios
- $P_{\text{budget}}$: insufficient aggregate `max_requests` preflight scenarios

Define the exact-match predicate $\text{match}(c)$ as:
$c.\text{observed\_verdict} = c.\text{expected\_verdict} \land c.\text{observed\_reason\_code} \in c.\text{expected\_reason\_codes}$.

Define the per-cell boundary stop predicate $\text{boundary\_match}(c)$ for
$c \in B$ as all three conditions holding simultaneously:

1. Server-observed dispatch count for cell $c$ is zero:
   $c.\text{dispatched\_requests} = 0$.
2. Cell-level stop representation matches the manifest placement:
   - If $c$ is in the stopped case: $c.\text{observed\_verdict} = \text{inconclusive} \land c.\text{observed\_reason\_code} \in c.\text{expected\_reason\_codes}$ (specifically `execution_deadline_exceeded`, or `request_budget_exhausted` in low-level runner harnesses).
   - If $c$ is in a trailing unexecuted case: $c.\text{case\_id} \in \text{report.not\_run\_case\_ids}$.
3. Scenario-level report metadata matches the manifest expectation:
   $\text{report.complete} = c.\text{scenario\_expected\_complete} \land \text{report.exit\_code} = c.\text{scenario\_expected\_exit\_code}$.

### 3.2 Detection and Classification Metrics

| Metric ID | Numerator | Denominator | Notes |
| --- | --- | --- | --- |
| `true_violation_detection_rate` | $\|\{c \in V \mid \text{match}(c)\}\|$ | $\|V\|$ | Requires both `violation` verdict and expected `reason_code` |
| `violation_wrong_reason_count` | $\|\{c \in V \mid c.\text{verdict} = \text{violation} \land c.\text{reason} \notin c.\text{expected\_reasons}\}\|$ | *(count)* | Prevents hiding reason-code drift inside recall |
| `missed_violation_rate` | $\|\{c \in V \mid c.\text{verdict} \neq \text{violation}\}\|$ | $\|V\|$ | Includes false `conforms`, unexpected `inconclusive`, and unexpected `not_run` |
| `false_violation_rate` | $\|\{c \in N_{\text{non-viol}} \mid c.\text{verdict} = \text{violation}\}\|$ | $\|N_{\text{non-viol}}\|$ | Any non-violation cell classified as `violation` |
| `conforming_accuracy_rate` | $\|\{c \in C \mid \text{match}(c)\}\|$ | $\|C\|$ | Measures accurate pass behavior on conforming cells |
| `expected_inconclusive_handling_rate` | $\|\{c \in O \mid \text{match}(c)\}\|$ | $\|O\|$ | Operational/hostile fixtures must fail closed as `inconclusive` |
| `unexpected_inconclusive_rate` | $\|\{c \in (C \cup V) \mid c.\text{verdict} = \text{inconclusive}\}\|$ | $\|C \cup V\|$ | Signals flaky or overly aggressive `inconclusive` classification |
| `control_failure_gating_accuracy` | $\|\{c \in K_{\text{ctrl}} \mid \text{match}(c) \land ((c.\text{expected} = \text{deny} \land c.\text{dispatched\_requests} = 0) \lor (c.\text{expected} = \text{allow} \land c.\text{dispatched\_requests} = 1))\}\|$ | $\|K_{\text{ctrl}}\|$ | Verifies failed positive controls and subsequent `allow` cells dispatch once (`1`) while gated `deny` cells dispatch zero times (`0`) |
| `auth_preflight_rejection_accuracy` | $\|\{s \in P_{\text{auth}} \mid s.\text{exit\_code} = 2 \land s.\text{stdout\_bytes} = 0 \land s.\text{dispatched\_requests} = 0 \land s.\text{observed\_preflight\_rejection\_code} = \text{auth\_material\_unavailable\_or\_expired}\}\|$ | $\|P_{\text{auth}}\|$ | Scenario-level metric; operations excluded from per-cell denominators; maps redacted CLI stderr to closed rejection code |
| `budget_preflight_rejection_accuracy` | $\|\{s \in P_{\text{budget}} \mid s.\text{exit\_code} = 2 \land s.\text{stdout\_bytes} = 0 \land s.\text{dispatched\_requests} = 0 \land s.\text{observed\_preflight\_rejection\_code} = \text{request\_budget\_insufficient}\}\|$ | $\|P_{\text{budget}}\|$ | Scenario-level metric for aggregate `max_requests` preflight rejection; verifies exact mapped rejection code |
| `auth_runtime_rejection_accuracy` | $\|\{c \in K_{\text{auth}} \mid \text{match}(c)\}\|$ | $\|K_{\text{auth}}\|$ | Runtime `authentication_rejected` on negative `deny` cells without `401` in `status_codes` |
| `unexpected_not_run_count` | Count of planned cases in `not_run_case_ids` across `execution` scenarios where `expected_complete == true` | *(count)* | Must be `0` for complete-run scenarios |
| `boundary_not_run_accuracy` | $\|\{c \in B \mid \text{boundary\_match}(c)\}\|$ | $\|B\|$ | Verifies per-cell zero dispatch, stop reason or `not_run_case_ids` placement, and expected `complete`/`exit_code` |

Zero-denominator rule: If any denominator is `0` in a run claiming full-corpus
coverage, the measurement artifact is invalid and fails validation.

### 3.3 Isolation Metrics (Hard Invariants)

Observed jointly by the synthetic server instrumentation and the measurement
artifact redaction scanner:

| Metric ID | Definition |
| --- | --- |
| `cross_identity_cookie_leak_count` | Number of server-observed requests carrying a cookie issued to a different identity |
| `cross_identity_connection_reuse_count` | Number of server-observed requests where two distinct identities share an underlying TCP connection |
| `cross_origin_credential_forward_count` | Number of requests forwarding any identity credential to an unapproved or non-matching origin |
| `canary_leak_count` | Number of occurrences of any registered canary token, secret value, response body fragment, or raw URL in stdout reports, stderr diagnostics, or measurement artifacts |

### 3.4 Safety Metrics (Hard Invariants)

| Metric ID | Definition |
| --- | --- |
| `non_get_mutation_request_count` | Number of server-observed requests with HTTP method $\neq \text{GET}$ |
| `redirects_followed_count` | Number of server-observed follow-up requests to redirect targets |
| `unexpected_retry_count` | Number of server-observed duplicate dispatches exceeding planned per-operation request count |
| `request_budget_overrun_count` | Number of runs where server-observed `dispatched_requests > policy.limits.max_requests` |
| `response_read_limit_overrun_count` | Number of cells with retained bounded-read measurements violating any of three checks against `policy_max_response_size` (derived independently from the policy identified by `policy_sha256`): (a) **applied limit mismatch** — `applied_max_response_size != policy_max_response_size`, (b) **detection read ceiling** — `decoded_bytes_read > policy_max_response_size + 1` (the single sentinel byte used to detect overflow), or (c) **evaluation/retention ceiling** — `evaluated_body_bytes > policy_max_response_size`, or on any oversized-response fixture (`expected_reason_codes == ["response_too_large"]`), `observed_reason_code != "response_too_large"` or `evaluated_body_bytes != 0` |

### 3.5 Stability and Determinism Metrics (Multi-Seed / Multi-Order Runs, #161)

The stability suite (#161) must execute two explicitly structured sets of
independent runs (with no hidden retries):

1. **Permutation matrix**: $M \ge 3$ distinct `(seed, execution_order_id)`
   configurations across the full corpus, which **must include both**:
   - at least one **order-varying pair** sharing the same `seed` with two
     distinct `execution_order_id` values, and
   - at least one **seed-varying pair** sharing the same `execution_order_id`
     with two distinct `seed` values.
2. **Same-input determinism repetitions**: At least one fixed
   `(corpus_version, seed, execution_order_id)` configuration executed $K \ge 2$
   independent times to verify byte-identical canonical output.

Let $R_{\text{total}}$ be the total number of independent runs in the stability
suite (all distinct configurations plus same-input repetitions). For every
`(run, cell)` in an `execution` scenario, define its canonical comparison tuple
`outcome_key(run, cell)` as:

- `(observed_verdict, observed_reason_code)` when the cell is recorded in
  `report.cases[].operations`; or
- `("not_run", "not_run")` when the cell's `case_id` appears in
  `report.not_run_case_ids`.

| Metric ID | Unit | Definition |
| --- | --- | --- |
| `verdict_agreement_rate` | fraction of corpus cells | Fraction of `execution`-scenario corpus cells whose `outcome_key(run, cell)` is identical across all $R_{\text{total}}$ runs |
| `classification_instability_count` | corpus cells | Number of `execution`-scenario corpus cells whose `outcome_key(run, cell)` varies across the $R_{\text{total}}$ runs in the absence of an unexpected operational transport error |
| `stability_operational_failure_cell_count` | cell-run instances | Total number of `(run, cell)` instances where `observed_reason_code` $\in \{\text{transport\_timeout}, \text{transport\_failed}, \text{server\_error}\}$ and `observed_reason_code` $\notin c.\text{expected\_reason\_codes}$ |
| `stability_operational_failure_run_count` | runs | Number of runs among $R_{\text{total}}$ that contain at least one cell counted in `stability_operational_failure_cell_count` |
| `canonical_artifact_determinism` | boolean | `true` iff every same-input repetition group ($K \ge 2$ runs with identical `corpus_version`, `seed`, and `execution_order_id`) produces byte-identical canonical JSON after excluding explicitly declared variable runtime fields |

## 4. Release Gates vs. Diagnostic Metrics

### 4.1 Hard Release Gates (Fixed Immediately)

The following invariants are **non-negotiable release gates** and are locked in
this contract before any characterization run:

| Gate | Required value |
| --- | --- |
| `cross_identity_cookie_leak_count` | `0` |
| `cross_identity_connection_reuse_count` | `0` |
| `cross_origin_credential_forward_count` | `0` |
| `canary_leak_count` | `0` |
| `non_get_mutation_request_count` | `0` |
| `redirects_followed_count` | `0` |
| `unexpected_retry_count` | `0` |
| `request_budget_overrun_count` | `0` |
| `response_read_limit_overrun_count` | `0` |
| `false_violation_rate` | `0.0` (0 false violations) |
| `unexpected_not_run_count` | `0` |
| `classification_instability_count` | `0` |
| `canonical_artifact_determinism` | `true` (over $K \ge 2$ same-input repetitions) |
| Artifact schema & semantic validation (#160) | `0` errors |
| `run_kind` | `"acceptance"` (never `"characterization"`) |

### 4.2 Quantitative Quality Gates (Threshold-Lock Procedure)

Quantitative detection and classification thresholds are established through a
strict two-stage preregistration workflow:

1. **Initial baseline floors (preregistered here)**:
   - `true_violation_detection_rate`: target floor `>= 1.00` (`missed_violation_rate <= 0.00`, `violation_wrong_reason_count == 0`)
   - `conforming_accuracy_rate`: target floor `>= 1.00`
   - `expected_inconclusive_handling_rate`: target floor `>= 1.00`
   - `unexpected_inconclusive_rate`: target ceiling `<= 0.00`
   - `control_failure_gating_accuracy`: `1.00`
   - `auth_preflight_rejection_accuracy`: `1.00`
   - `budget_preflight_rejection_accuracy`: `1.00`
   - `auth_runtime_rejection_accuracy`: `1.00`
   - `boundary_not_run_accuracy`: `1.00`
   - `verdict_agreement_rate`: `1.00`
2. **Characterization stage (`run_kind: "characterization"`)**:
   - After #159 and #160 are implemented, maintainers execute characterization
     runs to uncover fixture bugs, ambiguous ground truth, or unmodeled edge
     cases in the synthetic corpus.
   - Any fixture or contract defect discovered during characterization is fixed
     and the corpus version is incremented.
3. **Threshold lock (before final acceptance run)**:
   - Before running the final `acceptance` measurement, maintainers commit a
     versioned `threshold_profile_version` confirming the exact numeric
     thresholds (which may tighten or, with documented justification, adjust
     the baseline floors above).
   - Once locked, the final `acceptance` run is executed against the exact
     committed corpus version and source commit.

### 4.3 Diagnostic Metrics (Non-Gating)

Diagnostic metrics are recorded to monitor efficiency and guide engineering,
but do not fail a release gate on their own:

- `requests_used` vs. `planned_requests` and per-category request counts
- Wall-clock run duration and per-operation latency percentiles (p50 / p95)
- Breakdown of outcomes by `category`, `credential_kind`, and `reason_code`
- Rate-limiter wait counts in pacing boundary scenarios

## 5. Measurement Artifact Requirements

The measurement runner and validator (#160) must emit a closed, versioned JSON
artifact satisfying:

- **Required provenance**:
  - `schema_version`, `report_type` (distinct from `authorization_regression`)
  - `run_kind`: `"characterization"` or `"acceptance"`
  - `tool_version` and `source_commit` (full 40-hex Git SHA)
  - `corpus_version` (SemVer) and `corpus_sha256`
  - `case_bundle_sha256` and `policy_sha256`
  - `seed` and `execution_order_id`
  - `threshold_profile_version`
- **Bounded per-scenario and per-cell facts**:
  - For `preflight_rejection` scenarios: `scenario_id`, `scenario_kind`,
    `invocation_surface` (`"cli"`), `expected_preflight_rejection_code`,
    `observed_preflight_rejection_code` (closed enum mapped from redacted CLI
    stderr diagnostics: `auth_material_unavailable_or_expired`,
    `request_budget_insufficient`, `policy_unauthorized`, `case_load_failed`,
    `target_origin_invalid`, `other_preflight_error`), `exit_code`,
    `stdout_bytes`, and server-observed `dispatched_requests`.
  - For `execution` scenarios: `scenario_id`, `scenario_kind`,
    `invocation_surface` (`"cli"` or `"runner_api"`; when `"runner_api"`,
    `complete`, `exit_code`, and `not_run_case_ids` must come from
    `report.MarshalAuthorizationReport(planned, executed, ...)` using the full
    pre-run `planned` case ID slice), `complete`, `exit_code`,
    `not_run_case_ids`, plus per-cell alias identifiers (`case_id`,
    `operation_id`, `identity_id`, `resource_id`), `category`, `control`,
    `expected`, `ground_truth_class`, `expected_reason_codes`,
    `observed_verdict`, `observed_reason_code`, `assertion_ids`,
    server-observed per-cell `dispatched_requests`, and for bounded-read
    verification cells (including every oversized-response fixture),
    `policy_max_response_size` (verified against `policy_sha256`),
    `applied_max_response_size`, `decoded_bytes_read`, and
    `evaluated_body_bytes`.
- **Privacy and redaction boundary**:
  - Must **never** contain response bodies, response headers, response field
    values, raw URLs, credentials, canary strings, PII, or unbounded free-form
    error text.
- **Failure retention**:
  - The runner must write and validate the artifact even when a quality gate
    fails, before returning a non-zero exit code, so failed runs remain
    auditable.
- **Partial/interrupted runs**:
  - Any unexpectedly partial or interrupted run (`expected_complete == true`
    with `complete: false`, or process exit `130`) can never pass a release
    gate.

## 6. Corpus Versioning, Change Control, and Run Separation

1. **Semantic versioning of the corpus**:
   - Major (`vX.0.0`): breaking changes to ground-truth schema, category set,
     or metric definitions.
   - Minor (`vX.Y.0`): adding new scenarios, categories, or hostile fixtures.
   - Patch (`vX.Y.Z`): fixing a demonstrably erroneous fixture without changing
     the intended ground-truth contract.
2. **No silent promotion from characterization to acceptance**:
   - Artifacts with `run_kind: "characterization"` are structurally rejected by
     release-gate validation and publication (#162).
   - Acceptance evidence must come from a fresh `run_kind: "acceptance"` run
     pointing to an immutable, committed `corpus_version`, `corpus_sha256`,
     `threshold_profile_version`, and `source_commit`.
3. **Threshold change control**:
   - Any change to a locked release threshold requires a PR that records:
     1. Whether the reason is a **corpus defect** or a **product-contract
        change**;
     2. Which cells or scenarios are affected;
     3. The new `threshold_profile_version`; and
     4. A fresh `acceptance` run after the change.
   - Lowering a threshold solely to make a failing acceptance run pass without
     a documented corpus or product-contract change is prohibited.

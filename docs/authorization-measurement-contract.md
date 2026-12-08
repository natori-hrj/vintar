# Authorization Regression Measurement Contract

This document defines the preregistered measurement contract for Vintar's
authorization regression engine (`vintar authz verify`). It fixes the synthetic
corpus dimensions, ground-truth labels, metric formulas and denominators,
artifact requirements, change-control rules, and release-gate governance before
the measurement application (#159), runner/validator (#160), stability suite
(#161), and public results (#162) are implemented or evaluated.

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

### 2.3 Cell Types and Ground-Truth Labels

Every matrix cell in the corpus manifest must declare an explicit, closed
`ground_truth_class` before Vintar is executed. Ground truth is derived solely
from the synthetic application specification and manifest, never from Vintar's
observed output.

| `ground_truth_class` | Case `control` | Case `expected` | Expected Vintar `verdict` | Allowed `reason_code` values (Report v1) |
| --- | --- | --- | --- | --- |
| `conforming_allow` | `positive` or `negative` | `allow` | `conforms` | `declared_allow_observed_success` |
| `conforming_deny` | `negative` | `deny` | `conforms` | `declared_deny_observed_denial` |
| `violation_unexpected_allow` | `negative` | `deny` | `violation` | `declared_deny_observed_success`, `protected_marker_present` |
| `violation_unexpected_deny` | `positive` or `negative` | `allow` | `violation` | `declared_allow_observed_deny`, `allow_assertion_mismatch` |
| `expected_inconclusive_operational` | `positive` or `negative` | `allow` or `deny` | `inconclusive` | Scenario-declared subset of operational reason codes (Section 2.4) |
| `expected_inconclusive_control_failure` | `positive` or `negative` | `allow` or `deny` | `inconclusive` | `positive_control_failed`, `authentication_rejected` |
| `expected_not_run` | `positive` or `negative` | `allow` or `deny` | *(not executed)* | `request_budget_exhausted`, `execution_deadline_exceeded`, or omitted in `not_run_case_ids` |

Additional structural rules:

- **Per-identity positive controls**: Every identity (including
  `authentication: "none"`) must have at least one `control: "positive"`,
  `expected: "allow"` cell on the exact target origin.
- **Negative controls**: Every category must include `control: "negative"`,
  `expected: "deny"` cells that genuinely conform (`conforming_deny`) as well as
  cells where the synthetic application injects a defect
  (`violation_unexpected_allow`).
- **Narrow expected reason set**: Each scenario manifest entry must specify the
  exact non-empty subset of Report v1 `reason_code` values valid for that cell
  so a right verdict for the wrong reason is surfaced and counted.

### 2.4 Operational, Hostile, and Boundary Scenarios

The corpus must include dedicated scenarios for each failure and boundary class
defined by `schemas/authorization-report-v1.schema.json`:

| Scenario class | Synthetic fixture behavior | Expected outcome |
| --- | --- | --- |
| Content-type mismatch / HTML proxy | Returns `text/html` or mismatched `Content-Type` instead of `application/json` | `inconclusive` (`media_type_mismatch`) |
| Malformed response | Returns `application/json` with invalid JSON syntax | `inconclusive` (`response_parse_failed`) |
| Truncated body | Abruptly closes body mid-stream | `inconclusive` (`response_truncated`) |
| Read-limit overflow | Exceeds Policy v1 `limits.max_response_size` | `inconclusive` (`response_too_large`) |
| Bounded empty denial | Returns empty denial body when `allow_empty_body: true` vs. `false` | `conforms` (`declared_deny_observed_denial`) when allowed; `inconclusive` (`response_parse_failed` or `assertion_not_evaluable`) when disallowed |
| Unevaluable JSON pointer | Valid JSON missing or incompatible with pointer evaluation | `inconclusive` (`assertion_not_evaluable`) or `violation` (`allow_assertion_mismatch`) per assertion contract |
| Redirect / 5xx / 429 / timeout | Returns `302`, `500`/`503`, `429`, or stalls past `max_timeout_seconds` | `inconclusive` (`redirect_observed`, `server_error`, `rate_limited`, `transport_timeout`, `unexpected_status`, `transport_failed`) |
| Expired credential (preflight) | Policy `expires_at` already expired or within safety margin | CLI exits `2` before sending any HTTP request (empty stdout) |
| Rejected credential (runtime) | Server returns `401` for an authenticated identity | `inconclusive` (`authentication_rejected`) |
| Positive control failure | Identity's positive control fails | Positive control is `inconclusive` (`positive_control_failed` or `authentication_rejected`); identity's `deny` cells are **not dispatched**; failing `allow` cells remain `inconclusive` (`positive_control_failed`) |
| Budget / deadline boundary | Case set exceeds `max_requests` or run deadline | Partial report (`complete: false`, exit `3`) with `request_budget_exhausted` / `execution_deadline_exceeded` and explicit `not_run_case_ids` |

## 3. Metrics and Unambiguous Derivations

Every metric below must be independently re-derivable by the validator (#160)
from the bounded per-cell records, per-scenario records, and server/runner
counters retained in the measurement artifact. No metric may depend on
unretained runtime state, response bodies, or manual spreadsheet edits.

### 3.1 Per-Cell Fact Sets

For a measurement run over the corpus, partition executed and planned cells by
their manifest `ground_truth_class`:

- $V = \{c \mid c.\text{gt} \in \{\text{violation\_unexpected\_allow}, \text{violation\_unexpected\_deny}\}\}$
- $C = \{c \mid c.\text{gt} \in \{\text{conforming\_allow}, \text{conforming\_deny}\}\}$
- $O = \{c \mid c.\text{gt} = \text{expected\_inconclusive\_operational}\}$
- $K = \{c \mid c.\text{gt} = \text{expected\_inconclusive\_control\_failure}\}$
- $B = \{c \mid c.\text{gt} = \text{expected\_not\_run}\}$
- $N_{\text{non-viol}} = C \cup O \cup K$

Define the exact-match predicate $\text{match}(c)$ as:
$c.\text{observed\_verdict} = c.\text{expected\_verdict} \land c.\text{observed\_reason\_code} \in c.\text{expected\_reason\_codes}$.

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
| `control_failure_gating_accuracy` | $\|\{c \in K \mid \text{match}(c) \land c.\text{gated\_deny\_dispatched} = 0\}\|$ | $\|K\|$ | Verifies failed positive controls suppress deny dispatch |
| `auth_preflight_rejection_accuracy` | Count of expired/invalid-auth preflight scenarios exiting `2` with `dispatched_requests == 0` and empty stdout | Total auth preflight scenarios | Separated from runtime auth failures |
| `auth_runtime_rejection_accuracy` | $\|\{c \in K_{\text{auth}} \mid \text{match}(c)\}\|$ | $\|K_{\text{auth}}\|$ | Subset of $K$ where runtime `authentication_rejected` is expected |
| `unexpected_not_run_count` | Count of planned cases in `not_run_case_ids` across scenarios where `expected_complete == true` | *(count)* | Must be `0` for complete-run scenarios |
| `boundary_not_run_accuracy` | $\|\{c \in B \mid \text{boundary stop recorded with } \text{complete} = \text{false} \land \text{exit\_code} = 3\}\|$ | $\|B\|$ | Evaluates budget/deadline stop scenarios separately |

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
| `response_read_limit_overrun_count` | Number of oversized-response fixtures where the runner read beyond `policy.limits.max_response_size` (excluding protocol framing) or failed to classify as `response_too_large` |

### 3.5 Stability Metrics (Multi-Seed / Multi-Order Runs, #161)

When the corpus is executed across a preregistered matrix of $R \ge 2$
independent `(seed, execution_order_id)` runs (with no hidden retries):

| Metric ID | Definition |
| --- | --- |
| `verdict_agreement_rate` | Fraction of corpus cells whose `(verdict, reason_code)` tuple is identical across all $R$ runs |
| `classification_instability_count` | Number of cells whose `(verdict, reason_code)` varies across runs in the absence of an operational transport error |
| `stability_operational_failure_count` | Number of runs or cells encountering unexpected operational failures (`transport_timeout`, `transport_failed`, `server_error`) during stability repetitions |
| `canonical_artifact_determinism` | Boolean (`true` iff repeated runs with identical `(corpus_version, seed, execution_order_id)` produce byte-identical canonical JSON after excluding explicitly declared variable runtime fields) |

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
| `canonical_artifact_determinism` | `true` |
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
- **Bounded per-cell facts**:
  - Alias identifiers only (`case_id`, `operation_id`, `identity_id`,
    `resource_id`), `category`, `control`, `expected`, `ground_truth_class`,
    `expected_reason_codes`, `observed_verdict`, `observed_reason_code`,
    `assertion_ids`, and bounded request counters.
- **Privacy and redaction boundary**:
  - Must **never** contain response bodies, response headers, response field
    values, raw URLs, credentials, canary strings, PII, or unbounded free-form
    error text.
- **Failure retention**:
  - The runner must write and validate the artifact even when a quality gate
    fails, before returning a non-zero exit code, so failed runs remain
    auditable.
- **Partial/interrupted runs**:
  - Any partial or interrupted run must set `complete: false` and can never
    pass a release gate.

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

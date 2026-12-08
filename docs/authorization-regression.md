# Authorization regression contracts

This document describes the active Go authorization regression contract exposed
through `vintar authz verify`.

Authorization Case v1 (`schemas/authorization-case-v1.schema.json`) records only
explicit, operator-reviewed allow and deny expectations. Vintar does not infer
policy, roles, ownership, tenants, resource identifiers, or operations from
OpenAPI documents or observed responses.

Case aliases are limited to lowercase ASCII letters, digits, `_`, and `-`, with
a maximum length of 64 characters. Reviewers must still choose non-identifying
aliases: the schema cannot determine whether an otherwise valid alias contains
PII or sensitive business data.

Case v1 is read-only and accepts only literal GET targets. It rejects path
templates, runtime object-ID substitution, enumeration, and denial represented
as a 2xx empty result. Every identity and exact origin requires its own positive
control. This includes an explicitly unauthenticated identity, whose control can
be a reviewed public endpoint.

The separate `authorization_execution` policy
(`schemas/authorization-execution-policy-v1.schema.json`) is trusted operator
input supplied via `VINTAR_AUTHORIZATION_POLICY_JSON` (takes precedence) or
`VINTAR_AUTHORIZATION_POLICY_FILE`. It binds case digests, identities, exact
loopback origins (`VINTAR_TARGET_ORIGIN`), literal GET operations, expected
allow or deny outcomes, environment classes, and aggregate limits. It never
contains credential values.

Policy v1 authenticated identities may declare an optional `expires_at` RFC
3339 UTC timestamp ending in `Z`. When present, it must cover the conservative
duration of the complete multi-identity run plus the authentication safety
margin. Omitting it means that the policy declares no expiry metadata; it does
not cause Vintar to infer an expiry from credential material.

Execution composition builds a separate HTTP client, cookie jar, transport, and
connection pool for every identity, including unauthenticated identities.
Request budget, rate limiting, and the run deadline are shared across
identities. Provider-owned header names form one run-wide reserved set and are
checked against both client defaults and the final request for every identity.
Credential environment values are resolved only after complete secret-free
preflight across the selected cases and are never included in diagnostics or
representations.

The authorization runner executes approved GET operations sequentially, runs
every identity's positive controls before its other cells, and retains only
aliases, verdicts (`conforms`, `violation`, `inconclusive`), closed reason
codes, and bounded assertion IDs. A failed positive control prevents that
identity's deny cells from being sent. Its allow cells still run, but only a
response that satisfies every assertion can conform; rejection or assertion
mismatch remains inconclusive (`positive_control_failed`) because the credential
state was not established.

Response bodies are read only up to the trusted policy limit and discarded
immediately after assertion evaluation. Headers and URLs are not copied into
results. Empty denial bodies conform only when explicitly allowed, and non-empty
denial bodies require at least one forbidden JSON pointer; HTML proxies,
content-type mismatches, malformed JSON, truncated or oversized bodies,
unevaluable JSON pointers, and 3xx/429/5xx responses evaluate to `inconclusive`.
An explicitly allowed empty body may omit `Content-Type`; when present, every
`Content-Type` header value must parse cleanly and match the declared media type.

## CLI and report contract

Run reviewed cases against an authorized loopback target with:

```sh
vintar authz verify --cases <dir-or-file> --authorized
```

- **Target**: `VINTAR_TARGET_ORIGIN` must be an exact IPv4 or IPv6 loopback
  origin; non-loopback targets exit `2` before any request is sent.
- **Report**: stdout receives one closed JSON document conforming to
  `schemas/authorization-report-v1.schema.json` (`report_type: "authorization_regression"`).
  Reports never contain response bodies, response headers, response values,
  URLs, body digests, or credentials. The SQLi `regression-batch-report-v1`
  contract remains separate and unchanged.
- **Exit codes**: `0` pass, `1` violation (`fail` takes precedence over
  `inconclusive` and `not_run`), `2` preflight/usage/input/policy/operational
  error (empty stdout; redacted diagnostics on stderr), `3` inconclusive or not
  run, `130` interrupted.

Credential-bearing authorization jobs must run only in a protected CI
environment and must not expose credentials to forks or untrusted pull requests.
See the [Go CI guide](ci-integration.md#running-authorization-regression-verification-in-ci)
and the [authorization measurement contract](authorization-measurement-contract.md)
for the preregistered corpus, metrics, and release-gate definitions.

# GET/query Case Schema v2 generation contract

Contract version 1 defines the offline boundary between `discover` / `review-draft`
artifacts and generated SQLi Case Schema v2 files. It is the contract for the
downstream profile, materializer, CLI, and end-to-end work; the generator command
itself is not introduced by this issue.

## Trust boundary

Generation is an offline transformation, not an authorization decision. A generated
case is inert input. `vintar sqli verify` may execute it only after the existing
`--authorized`, loopback, trusted-origin, and runtime-policy checks all pass. The
runtime policy remains independently managed and is never generated from a case or
from discovery artifacts.

The operator must review target selection, every retained baseline value, expected
verdict, symbolic `identity_id`, environment class, and operation behavior. A GET
method is not by itself evidence that an application has no side effects. Generation
requires the configuration to attest both `side_effect = "no_side_effect"` with
`side_effect_confirmed = true` and
`synthetic_non_secret_values_confirmed = true`; missing, false, or unknown values are
rejected. Credential values, credential source names, cookies, authorization headers,
and other secrets are not valid inputs. Diagnostics identify a field or artifact,
never a supplied value.

## Inputs and revalidation

A generation request contains these bounded local inputs:

1. the exact OpenAPI 3.0 or 3.1 document bytes and workspace-relative source label;
2. one current `discovery_draft_bundle` schema v2 artifact;
3. the schema v1 answers used by `review-draft`;
4. one current `discovery_draft_review` schema v2 report; and
5. a closed generation configuration with `config_version = 1`.

The configuration supplies one reviewed `input_id`, a symbolic `identity_id`, an
environment class, a versioned probe-profile identifier, one or more requested check
types, the absolute target URL and origin, and `replace` or `append` injection mode.
The complete acceptance configuration is
[`config-v1.toml`](../tests/golden/generation/get-query/config-v1.toml). Unknown keys,
duplicate checks, unknown profile versions, and values outside the Case Schema v2
bounds are rejected.

The replayable acceptance input chain consists of
[`openapi.json`](../tests/golden/generation/get-query/openapi.json),
[`draft-v2.json`](../tests/golden/generation/get-query/draft-v2.json),
[`answers-v1.json`](../tests/golden/generation/get-query/answers-v1.json), and
[`review-v2.json`](../tests/golden/generation/get-query/review-v2.json). The canonical
JSON of the supplied review must equal the canonical JSON of the report regenerated
from the first three inputs. JSON whitespace and object key order do not affect
equality.

Before producing any output, the generator performs the same current-document checks
as `materialize-case`:

- parse the OpenAPI document without network reference resolution;
- rebuild the inventory and require the draft source, generator version,
  `spec_sha256`, operations, parameters, selection, and order to match;
- regenerate `review-draft` from the exact draft and answers and require canonical
  equality with the supplied review report;
- require the selected input to be a retained, resolved scalar query parameter of a
  literal GET operation, and require every other retained query parameter to have a
  concrete reviewed value; and
- require the target URL to contain no user info, fragment, or query, to have the
  configured origin, and to have a byte-preserved path equal to the reviewed OpenAPI
  path.

The entire request fails before publication if any input is stale, edited,
unreviewed, omitted at the selected input, has unconfirmed or unknown side effects,
contains an unsupported check/profile, or cannot produce every requested case. There
is no partial case set.

## Mapping to Case Schema v2

Each pair of selected input and requested check is one generation unit and produces
one case. Units are ordered `sqli.boolean`, `sqli.error`, then `sqli.time`; unsupported
types are rejected rather than sorted after known types.

| Case field | Source |
| --- | --- |
| `version` | constant integer `2` |
| `identity_id` | generation configuration |
| `expected_verdict` | regenerated review report |
| `request.method` | constant `GET`, verified against the draft operation |
| `request.url`, `request.allowed_origin` | validated generation target |
| `request.params` | regenerated concrete query values in draft order, excluding reviewed optional omissions |
| `injection.location` | constant `query` |
| `injection.name` | selected input name |
| `injection.occurrence` | zero-based position among retained parameters with that name |
| `injection.mode` | generation configuration |
| `probes`, `limits` | one complete expansion of the selected versioned profile |
| `approval.method`, `approval.path` | regenerated literal GET operation |
| `approval.environment_class` | generation configuration |

Review provenance is a generation gate and manifest fact; it is not added to the GET
approval table because the published v2 schema is closed. Likewise, the side-effect
attestation is not execution authority and is not copied into the GET case. The
symbolic identity never contains a credential or credential locator.

Concrete scalar query values are converted to `request.params` strings using the same
rules as `materialize-case`: UTF-8 strings are preserved verbatim, booleans encode as
`"true"` or `"false"`, JSON integers encode as their canonical decimal string, and
finite floating-point values encode with Vintar strict canonical JSON float
formatting.

Every profile expansion must provide `limits.requests_per_second` from 0.1 through
10.0, together with these per-check probe and limit fields:

- Boolean: distinct nonempty `true_payload` and `false_payload`, `max_requests = 6`,
  and `timeout_seconds` from 0.1 through 60.0;
- Error: one nonempty `error_payload`, `max_requests = 4`, and `timeout_seconds` from
  0.1 through 60.0; and
- Time: distinct nonempty `delay_payload` and `control_payload`,
  `expected_delay_seconds` from 0.25 through 2.0, `max_requests = 9`, and
  `timeout_seconds` from `expected_delay_seconds + 0.5` through 8.0.

Every value must also satisfy the current Case Schema v2 parser and published JSON
Schema. A replacement probe equal to its reviewed baseline is rejected.

## Deterministic identity, bytes, and publication

For each unit, construct the Case Schema v2 logical object without `id`. In that
logical object, `version`, `injection.occurrence`, and `limits.max_requests` are JSON
integers, while `limits.requests_per_second`, `limits.timeout_seconds`, and
`probes.expected_delay_seconds` are JSON floating-point numbers (preserving an
explicit decimal point for integral values such as `2.0`, `5.0`, and `1.0`). Encode
that object with Vintar strict canonical JSON (lexicographically ordered object keys,
preserved array order and JSON numeric kind), hash those bytes with SHA-256, and set
`id` to `case-` followed by the first 32 lowercase hexadecimal characters. The file
name is exactly `<id>.toml`.

The TOML writer uses the field and table order shown by the acceptance cases, UTF-8,
LF line endings, one final LF, basic strings, decimal integers for counts, and an
explicit decimal point for integral floating-point values. Basic strings use the same
deterministic TOML escaping as `materialize-case`: escape `"` as `\"`, `\` as `\\`,
backspace (`U+0008`) as `\b`, tab (`U+0009`) as `\t`, LF (`U+000A`) as `\n`, form
feed (`U+000C`) as `\f`, CR (`U+000D`) as `\r`, and all other C0 control characters
(`U+0000`–`U+001F`) plus DEL (`U+007F`) as uppercase four-digit `\uXXXX`; emit all
other valid Unicode scalar values (including printable ASCII and non-ASCII characters
such as `é`) directly as unescaped UTF-8. Parameters use two-element arrays and
retain their regenerated draft order. No time, randomness, process path, map
iteration order, or ambient environment contributes to the result.

Cases are published in the unit order above. Their manifest entries use that same
order and record case ID, check type, full generation-unit SHA-256, file name, and the
lowercase SHA-256 of the exact TOML bytes, together with the review report's
schema/generator versions, `spec_sha256`, `draft_bundle_sha256`, `input_id`, and
`review_sha256`. The review digest is the lowercase SHA-256 of the exact regenerated
`review-draft` bytes, so it binds the complete parameter decisions, value digests,
sources, expected verdict, and operation source without depending on formatting in
the supplied review file. The manifest is compact UTF-8 JSON with the root order
`schema_version`, `report_type`, `generator_version`, `review`, `cases`; review order
`schema_version`, `report_type`, `generator_version`, `spec_sha256`,
`draft_bundle_sha256`, `review_sha256`, `input_id`; and entry order `id`, `type`,
`unit_sha256`, `file`, `sha256`. Its fixed name is `manifest-v1.json` and it has one
final LF.

The requested output is one new directory. The generator renders and validates the
complete directory in a sibling staging directory, then publishes it with one atomic
no-replace directory rename. An existing directory is reused only when it is a real,
non-symlink directory containing exactly the expected names and bytes. An existing
different directory (including an existing empty directory), unsafe link,
cancellation, or publication race fails without overwriting it or exposing a partial
case set.

The acceptance cases (including the non-ASCII UTF-8 baseline value `"café"` to fix
direct UTF-8 TOML string encoding) are:

- [`case-2c5ab4af7f0df354c48201d35fc785ff.toml`](../tests/golden/generation/get-query/case-2c5ab4af7f0df354c48201d35fc785ff.toml)
- [`case-7d7a821c3aa1ac5563fc227ae170b88d.toml`](../tests/golden/generation/get-query/case-7d7a821c3aa1ac5563fc227ae170b88d.toml)
- [`case-81ebe2b5e27cb84323329eaeba513f40.toml`](../tests/golden/generation/get-query/case-81ebe2b5e27cb84323329eaeba513f40.toml)

Their exact order, names, byte hashes, and replayable review provenance are fixed by
[`manifest-v1.json`](../tests/golden/generation/get-query/manifest-v1.json).

They are downstream acceptance vectors, not a recommended SQLi probe profile. Profile
semantics and payload selection are defined by the profile work that follows this
contract.

## Compatibility boundary

`materialize-case` remains the legacy single-output Case Schema v1 command and keeps
its existing config and summary contract. It does not gain identity, approval, batch
generation, profile selection, or executable-v2 behavior. The new generator accepts
only the current v2 draft and review artifacts and emits only Case Schema v2 GET/query
cases. It performs no network execution, POST JSON generation, credential discovery,
runtime-policy generation, or migration of older artifacts.

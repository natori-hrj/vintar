# Third-party SQLi evaluation

> [!NOTE]
> This is a historical v0.6.0/Python evaluation record. The v0.7.0 source tree
> contains no Python implementation, test tooling, or third-party measurement
> runner. Use the
> [v0.6.0 tag](https://github.com/natori-hrj/vintar/tree/v0.6.0) to reproduce
> the documented procedure.

This manual measurement exercises the complete Vintar pipeline against DSVW
(SQLite), sqli-dojo-docker (MySQL 8), and OWASP Training Lab (PostgreSQL 16),
three independent deliberately vulnerable projects. Each target contributes two
reviewed inputs per check type. The combined sample is `n=6` Boolean, `n=6` Time,
and `n=6` Error; it is not a
statistical precision claim and is not combined with Vintar's synthetic or
repository-owned SQLite measurements.

## Ground truth and scope

Both labels come from the pinned upstream source at commit
`9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908`, not from Vintar output. The reviewed
line ranges and SHA-256 digests are recorded in `third_party/sqli/targets.toml`.

- `dsvw-blind-boolean-id` is positive because DSVW concatenates the `id` query
  parameter into a SQLite statement.
- `dsvw-version-query` is negative because `v` only changes displayed version text
  and never reaches a SQL sink. This is weaker negative evidence than a
  parameterized twin. A third-party parameterized comparison is deferred until
  Vintar can address VAmPI's path parameter without an adapter.
- `dsvw-time-id` uses the same positive SQL sink with the explicit conditional
  `RANDOMBLOB(300000000)` expression derived from DSVW's documented time attack at
  `dsvw.py:10`.
- `dsvw-time-version-query` uses the same reflected-only `v` negative. It remains a
  weaker negative than a parameterized-safe endpoint.
- `dsvw-error-id` is positive because the handler concatenates `id` into SQLite
  and returns the caught `sqlite3.OperationalError` traceback in the response.
  The reviewed source reference spans both the sink and exception response.
- `dsvw-error-version-query` uses the same reflected-only `v` negative. It does
  not reach SQL and is weaker evidence than a parameterized-safe endpoint.

Both Error records use the same explicit single-quote payload fixed before
measurement. It was not changed after observing either result.

The sqli-dojo-docker labels come from commit
`81f20037de323376d8a7651377e3a3971efdbae8`, whose archive SHA-256 is
`6c0218fef749fddec28560af883865eb4178ed998d5cc927a5e3592add50b88f`.
For each technique, `id` is positive because `src/lookup_person.php:4-18`
concatenates it into a MySQL query. The independent `source` negative is handled
by `src/common/view_source.php:1-31`, which renders the page source and terminates
before the vulnerable page reaches SQL. The Boolean numeric predicates, MySQL
`SLEEP(0.5)` Time relation, Error quote, and 0.5-second Time expectation were all
fixed for each measurement. The confirmation input revision is recorded below.

The OWASP Training Lab labels come from MIT-licensed commit
`9cb62dd2e30b08a0ddc753247c62b54b90e933ed`, whose archive SHA-256 is
`5d0c805d86cd6a3ec8d95afdb2fdae99cab5dc765842dac4e6d122c171737db4`.
The Boolean and Error positive records use the raw PostgreSQL interpolation in
`app/categories/a03_injection/routes.py:104-112`; the Time positive uses the
documented blind `pg_sleep` sink at lines 123-136. All three negative records use
the GET-only greeting at lines 115-120. That route reflects `name` into HTML but
never reaches SQL: it is an independent Boolean negative because predicates
cannot affect a query, a Time negative because it has no delay sink, and an Error
negative because it cannot disclose a DBMS diagnostic. Reflection can still make
the Boolean detector abstain, which is recorded rather than suppressed.

The Boolean LIKE-context predicates, PostgreSQL `pg_sleep(0.5)` relation, Error
quote, and 0.5-second Time expectation were fixed before the first measurement.
The Error-positive route does not render PostgreSQL exceptions; its generic 500
is therefore recorded as a non-decision rather than being relabeled. The POST
error-disclosure route is outside this GET-only phase.

The Time threshold was fixed before measurement at `expected_delay_seconds = 0.5`
with a five-second per-request timeout. DSVW's delay is CPU-bound, so this choice
and its ground-truth labels were not adjusted after observing the host result.

The run is local-only. Preparation verifies the pinned archive before building and
records the local image digest. Measurement uses `--pull=never`, an internal Docker
network, and an ephemeral loopback-only published port. It runs a fresh target
and fresh declared database volume for every record and mode.

## Measurement input revisions

Inputs are fixed for each measurement. The entries below identify explicit
confirmation configurations and record any earlier measurements.

- `owasp-lab` / `owasp-lab-boolean-greet` / confirmation. The reviewed configuration uses explicit confirmation inputs. No earlier preset measurement is recorded.
- `owasp-lab` / `owasp-lab-boolean-search` / confirmation. The reviewed configuration uses explicit confirmation inputs. No earlier preset measurement is recorded.
- `sqli-dojo` / `sqli-dojo-boolean-id` / confirmation. The initial numeric-preset measurement returned `candidate_confirmation_mismatch` (non-decision). The target's character filtering removed the distinction between the two confirmation predicates. The fixture was then revised to use explicit confirmation inputs. The tables show the post-revision remeasurement.

## Reviewed measurement

The following block is generated from the actual report format and checked by
`scripts/run_third_party_sqli_measurement.py`. A run fails after saving its JSON
artifact if this reviewed summary drifts.

The current reviewed fixture is a real maintainer-run schema version 10 report,
copied byte-for-byte and validated through the public report path.
Versions 2 and 3 introduced
per-technique records and Error evidence. Version 4 generalizes that contract to
multiple independently prepared targets:

- `schema_version` changes from `1` to `2`.
- `counts["six_probe"]` moves to
  `counts["sqli.boolean"]["six_probe"]`.
- `counts["confirmation"]` moves to
  `counts["sqli.boolean"]["confirmation"]`.
- Time results are separate under `counts["sqli.time"]["nine_probe"]`; they are
  never combined with Boolean counts.
- Every record adds `check_type`.
- A Boolean record's `confirmation` object moves to the common sibling key
  `detail`. Time records also use `detail` for their timing status, reason, and
  request count.

Version 3 added `counts["sqli.error"]["error_probe"]`, Error records whose `detail`
contains the redacted Error result evidence, and the Error-only `candidate`
classification. A candidate means the positive ground-truth record produced
`INCONCLUSIVE / dbms_error_disclosed` with the reviewed DBMS evidence. It is not a
TP or a `VULNERABLE` verdict. Error negatives retain TN/FP/FN/non-decision under
the existing decision contract.

Version 4 moves the former `target` object to target-id-keyed `targets`, adds
`target_id` to every record, moves the former counts tree to `counts.overall`, and
adds the same complete tree for each target under `counts.by_target`.

Version 9 added
request-ordered wire provenance with
`sequence`, `role`, `wire_status_code`, `wire_body_size`, and
`wire_body_sha256`. Exact production observations provide
`analyzer_status_code` and `truncated`; Boolean, confirmation, and Error also
provide `analyzer_body_size` and `analyzer_body_sha256`. Every Boolean and
confirmation entry requires `normalization_applied` and
`normalized_echo_count`: the boolean says whether context-bound complete-value
echo normalization changed the analyzer body, and the integer counts the
normalized echo sites. Time provides
`outcome`, and Error provides sorted `matches` whose entries contain only
`dbms` and `signature_id`. Equality and repeat-pair stability flags are derived
from analyzer digests. The report never stores bodies, payloads, headers,
cookies, matched text, or URLs with query values.
Version 9 applies the current confirmation precedence: per-kind stability,
cross-predicate TRUE/FALSE pair reproduction, then the remaining relation.
Version 8 used the previous confirmation reason rules and cannot be interpreted
as current output.
Versions 5 and 6 used wire-derived analytical facts that are unreliable under
content encoding, while v7 lacks required Boolean normalization evidence. All
older versions and mixed shapes are rejected rather than inferred or upgraded.

Version 10 replaces response-only evidence with a strict request-ordered
`attempts` union: `response`, `no_response`, or a single trailing
`not_dispatched` stop. Responses retain separately named analyzer and wire
facts; Boolean repeats retain the production comparison result; complete Time
runs retain only eight boolean decision predicates; and every measured
non-decision retains production `decision_facts`. No bodies, payloads, query
values, headers, cookies, exception text, elapsed values, medians, spans,
thresholds, margins, or matched DBMS text are stored. Public validation rejects
v9 and older reports and tells maintainers to rerun the measurement. The
reviewed v10 fixture follows the same validation path as newly produced reports.

Reviewed report schema version: `10`.

Each reviewed target metadata object records the prepared app image ID and the resolved
digest-pinned auxiliary `service_images` map. The runner compares that map with
the declaration before starting Compose, so the report identifies every image
that participated in the measurement.

Across all three targets, Boolean six-probe and confirmation modes each record
TP 3, TN 3, and no non-decisions after context-bound echo normalization. Time
records TP 3, TN 3, and no non-decisions. Error records candidate 2, TN 3, and
non-decision 1. The remaining non-decision stays listed below rather than being
relabeled.

<!-- third-party-measurement:start -->
| Target | Check type | Record | Mode | Expected label | Actual verdict | Reason | Detail status | Requests | Classification |
| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- |
| dsvw | sqli.boolean | dsvw-blind-boolean-id | confirmation | positive | inconclusive | boolean_candidate | matched | 18 | tp |
| dsvw | sqli.boolean | dsvw-blind-boolean-id | six_probe | positive | inconclusive | boolean_candidate | not_configured | 6 | tp |
| dsvw | sqli.error | dsvw-error-id | error_probe | positive | inconclusive | dbms_error_disclosed | matched | 4 | candidate |
| dsvw | sqli.error | dsvw-error-version-query | error_probe | negative | not_detected | dbms_error_not_observed | not_matched | 4 | tn |
| dsvw | sqli.time | dsvw-time-id | nine_probe | positive | inconclusive | timing_pattern_matched | candidate | 9 | tp |
| dsvw | sqli.time | dsvw-time-version-query | nine_probe | negative | not_detected | timing_pattern_not_matched | not_confirmed | 9 | tn |
| dsvw | sqli.boolean | dsvw-version-query | confirmation | negative | not_detected | no_boolean_difference | not_eligible | 6 | tn |
| dsvw | sqli.boolean | dsvw-version-query | six_probe | negative | not_detected | no_boolean_difference | not_configured | 6 | tn |
| owasp-lab | sqli.boolean | owasp-lab-boolean-greet | confirmation | negative | not_detected | no_boolean_difference | not_eligible | 6 | tn |
| owasp-lab | sqli.boolean | owasp-lab-boolean-greet | six_probe | negative | not_detected | no_boolean_difference | not_configured | 6 | tn |
| owasp-lab | sqli.boolean | owasp-lab-boolean-search | confirmation | positive | inconclusive | boolean_candidate | matched | 18 | tp |
| owasp-lab | sqli.boolean | owasp-lab-boolean-search | six_probe | positive | inconclusive | boolean_candidate | not_configured | 6 | tp |
| owasp-lab | sqli.error | owasp-lab-error-greet | error_probe | negative | not_detected | dbms_error_not_observed | not_matched | 4 | tn |
| owasp-lab | sqli.error | owasp-lab-error-search | error_probe | positive | inconclusive | non_success_status | inconclusive | 4 | non_decision |
| owasp-lab | sqli.time | owasp-lab-time-check-username | nine_probe | positive | inconclusive | timing_pattern_matched | candidate | 9 | tp |
| owasp-lab | sqli.time | owasp-lab-time-greet | nine_probe | negative | not_detected | timing_pattern_not_matched | not_confirmed | 9 | tn |
| sqli-dojo | sqli.boolean | sqli-dojo-boolean-id | confirmation | positive | inconclusive | boolean_candidate | matched | 18 | tp |
| sqli-dojo | sqli.boolean | sqli-dojo-boolean-id | six_probe | positive | inconclusive | boolean_candidate | not_configured | 6 | tp |
| sqli-dojo | sqli.boolean | sqli-dojo-boolean-source | confirmation | negative | not_detected | no_boolean_difference | not_eligible | 6 | tn |
| sqli-dojo | sqli.boolean | sqli-dojo-boolean-source | six_probe | negative | not_detected | no_boolean_difference | not_configured | 6 | tn |
| sqli-dojo | sqli.error | sqli-dojo-error-id | error_probe | positive | inconclusive | dbms_error_disclosed | matched | 4 | candidate |
| sqli-dojo | sqli.error | sqli-dojo-error-source | error_probe | negative | not_detected | dbms_error_not_observed | not_matched | 4 | tn |
| sqli-dojo | sqli.time | sqli-dojo-time-id | nine_probe | positive | inconclusive | timing_pattern_matched | candidate | 9 | tp |
| sqli-dojo | sqli.time | sqli-dojo-time-source | nine_probe | negative | not_detected | timing_pattern_not_matched | not_confirmed | 9 | tn |

| Check type | Mode | Candidate | TP | TN | FP | FN | Non-decision |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sqli.boolean | six_probe | - | 3 | 3 | 0 | 0 | 0 |
| sqli.boolean | confirmation | - | 3 | 3 | 0 | 0 | 0 |
| sqli.time | nine_probe | - | 3 | 3 | 0 | 0 | 0 |
| sqli.error | error_probe | 2 | - | 3 | 0 | 0 | 1 |

### Cross-target results

Cells list TP/TN/FP/FN/non-decision. Error cells append candidate. A dash means the technique does not use TP.

| Target (DBMS) | Boolean six_probe | Boolean confirmation | Time nine_probe | Error error_probe |
| --- | --- | --- | --- | --- |
| dsvw (sqlite) | 1/1/0/0/0 | 1/1/0/0/0 | 1/1/0/0/0 | —/1/0/0/0/1 |
| owasp-lab (postgresql) | 1/1/0/0/0 | 1/1/0/0/0 | 1/1/0/0/0 | —/1/0/0/1/0 |
| sqli-dojo (mysql) | 1/1/0/0/0 | 1/1/0/0/0 | 1/1/0/0/0 | —/1/0/0/0/1 |

### Known non-decisions

- `owasp-lab` / `owasp-lab-error-search` / `sqli.error` / `error_probe`: `non_success_status`.
<!-- third-party-measurement:end -->

The previously documented Time run used an AMD Ryzen AI 5 PRO 340 (12 logical CPUs) with
Docker Engine 29.9.2 and Docker Compose 5.6.1. The positive completed all nine
requests and was `INCONCLUSIVE / timing_pattern_matched`; the reflected negative
was `NOT_DETECTED / timing_pattern_not_matched`. An earlier run on the same model,
under the pre-Phase 15-2 analyzer, produced `unstable_timing` solely because the
CPU-bound Delay samples varied with host performance or scheduling. Phase 15-2 no
longer treats Delay variance alone as instability; it requires the Delay samples
to remain separated from the Control band. Neither historical outcome is a reason
to tune the fixed inputs or threshold.

The first Phase 12-1 run exposed a query-encoding integration defect. DSVW applies
RFC 3986 percent decoding but does not convert `+` to a space. Vintar previously
serialized the reviewed preset's spaces as `+`, causing malformed SQLite expressions
and `INCONCLUSIVE / non_success_status`. Vintar now serializes spaces as `%20` and
literal plus signs as `%2B`. With the same label, initial value, payloads, and
expectation, the real SQL-backed positive produces `boolean_candidate` in both modes
and its confirmation relation matches after eighteen requests.

The reflected safe value produces stable responses, and each appended predicate is
also reflected. Context-bound complete-value echo normalization removes only that
reviewed reflection before comparison, so both Boolean modes now produce
`NOT_DETECTED / no_boolean_difference`. This remains weaker negative evidence than
a parameterized SQL sink because the parameter never reaches SQL.

On sqli-dojo-docker, both Boolean modes reported
`INCONCLUSIVE / boolean_candidate` for the positive record. The confirmation
detail was `matched / confirmation_pattern_matched` after eighteen total
requests, so the reviewed Boolean confirmation record is now a TP. The MySQL Time positive produced
`timing_pattern_matched`, and the Error positive disclosed the reviewed
`mysql_syntax_error_1064` signature. All three `source` negatives were true
negatives.

On OWASP Training Lab, the PostgreSQL Time positive produced
`timing_pattern_matched` and the `greet` Time negative was a true negative. The
Error positive returned a generic non-success page without a PostgreSQL signature,
so it remains `INCONCLUSIVE / non_success_status`; the Error negative was a true
negative. Context-bound complete-value echo normalization makes the non-SQL greeting
a true negative and isolates the search route's SQL-driven difference, producing
`boolean_candidate` in both six-probe and confirmation modes. No payload, threshold,
label, or expected verdict was changed after observing the run.

The Boolean classification contract matches `docs/sqli-boolean-evaluation.md`: only
`INCONCLUSIVE / boolean_candidate` is a positive decision, only `NOT_DETECTED` is a
negative decision, and every other result is a non-decision. Confirmation cannot
turn a result into `NOT_DETECTED` or `VULNERABLE`.

For Time, `INCONCLUSIVE / timing_pattern_matched` is the positive decision and
`NOT_DETECTED / timing_pattern_not_matched` is the negative decision. Other Time
results are non-decisions. For Error, a reproducible signature is reported as a
candidate rather than TP because its product verdict remains `INCONCLUSIVE`;
`NOT_DETECTED / dbms_error_not_observed` is the negative decision. Counts for all
three check types are never combined, and this small sample makes no precision
claim.

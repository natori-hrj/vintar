# GET/query SQLi probe profiles

Versioned probe profiles (`internal/sqliprofile`) deterministically expand an
explicit SQL dialect, syntax context, and profile version into Case Schema v2
`[probes]` and `[limits]` for offline GET/query generation. Profiles never guess
an unspecified dialect, never perform network or filesystem I/O, and never grant
execution authority.

## Profile identifiers and versions

Each profile uses an explicit canonical identifier of the form
`<dialect>.<context>.v<version>`:

| Profile ID | Dialect | Context | Supported checks | Error signature allowlist |
| --- | --- | --- | --- | --- |
| `mysql.numeric.v1` | `mysql` | `numeric` | `sqli.boolean`, `sqli.error`, `sqli.time` | `mysql` / `mysql_syntax_error_1064` |
| `mysql.string-quoted.v1` | `mysql` | `string-quoted` | `sqli.boolean`, `sqli.error`, `sqli.time` | `mysql` / `mysql_syntax_error_1064` |
| `postgresql.numeric.v1` | `postgresql` | `numeric` | `sqli.boolean`, `sqli.error`, `sqli.time` | `postgresql` / `postgresql_syntax_error` |
| `postgresql.string-quoted.v1` | `postgresql` | `string-quoted` | `sqli.boolean`, `sqli.error`, `sqli.time` | `postgresql` / `postgresql_syntax_error` |
| `sqlite.numeric.v1` | `sqlite` | `numeric` | `sqli.boolean`, `sqli.error` | `sqlite` / `sqlite_operational_syntax` |
| `sqlite.string-quoted.v1` | `sqlite` | `string-quoted` | `sqli.boolean`, `sqli.error` | `sqlite` / `sqlite_operational_syntax` |

Unversioned names, unknown versions, unsupported dialects (such as `generic`,
`auto`, `mssql`, or `oracle`), and `sqli.time` on `sqlite` profiles are rejected
rather than guessed.

## Check plans, budgets, and limits

Every profile expansion matches the exact request schedule and limits enforced by
`casefile.Parse`, `schemas/regression-case-v2.schema.json`, and `vintar sqli verify`:

- **Boolean (`sqli.boolean`)**: `max_requests = 6` (`baseline`, `true`, `false`,
  `baseline`, `false`, `true`), `requests_per_second = 2.0`,
  `timeout_seconds = 5.0`. `true_payload` and `false_payload` are distinct,
  nonempty, baseline-preserving SQL predicates.
- **Error (`sqli.error`)**: `max_requests = 4` (`baseline`, `probe`, `baseline`,
  `probe`), `requests_per_second = 2.0`, `timeout_seconds = 5.0`. The error probe
  must never match any signature in the reviewed DBMS diagnostic allowlist.
- **Time (`sqli.time`)**: `max_requests = 9` (3 repetitions each of `baseline`,
  `control`, and `delay`), `expected_delay_seconds = 0.5`,
  `requests_per_second = 2.0`, `timeout_seconds = 2.0`, requiring a minimum
  timing deadline of `22.0` seconds (`9 * timeout + 8 / rps`), well within
  `sqli verify`'s default `45.0` second timing deadline.

In `append` mode, profiles emit the SQL suffix appended to the reviewed baseline
at execution time. In `replace` mode, profiles prefix the reviewed baseline so
baseline-preserving predicates remain valid SQL. Empty numeric baselines, empty
or duplicate probes, non-text characters, probes longer than 512 Unicode scalar
values, replacement probes equal to the baseline, and out-of-range limits are
rejected with content-free diagnostics.

## Artifact recording

Because published Case Schema v2 is closed (`additionalProperties: false`),
profile identifiers and versions are not added as extra TOML keys inside case
files. Instead, the generator records the exact expanded `[probes]` and `[limits]`
in the TOML case (which deterministically binds them into `unit_sha256` and
`case-<id>`), while the typed `Expansion` carries `ProfileID`, `ProfileVersion`,
`Dialect`, `Context`, `ErrorSignatures`, and `TimeSchedule` for offline validation
and downstream generation provenance.

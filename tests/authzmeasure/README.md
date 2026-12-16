# Authorization characterization

This maintainer command measures the [synthetic corpus](../authzcorpus) against
the [measurement contract](../../docs/authorization-measurement-contract.md).
It accepts only a seed and scenario order. Each run owns its temporary case
files, synthetic credentials, and IPv4 loopback listeners. It exercises
`cli.Run` for CLI scenarios and `execution.RunAuthorizationBatch` with the
full planned case list for the two deadline scenarios. The process runs
sequentially because the CLI reads its workspace and environment directly.

Build from a clean Git checkout. Keep the binary and evidence outside it.

```sh
work=$(mktemp -d)
go build -buildvcs=true -o "$work/authzmeasure" ./tests/authzmeasure
"$work/authzmeasure" -seed 42 -order canonical > "$work/report.json"
"$work/authzmeasure" -validate "$work/report.json"
```

The default seed is 1. Orders are `canonical` (default), `reverse`, and
`seeded_shuffle`. Validation is offline and checks the revision embedded in
the validator binary. Use the binary built from the same commit.

| Exit | Meaning |
| --- | --- |
| 0 | Complete characterization within the preregistered baseline |
| 1 | Valid evidence outside the baseline |
| 2 | Invalid arguments, build, artifact, failed run, or incomplete evidence |
| 130 | Measurement interrupted by SIGINT |

Save stdout even on failure. A quality failure emits a validated artifact.
An interrupted or failed run retains the measured prefix and any available
terminal counters. If a scenario used budget or reached a server without
a usable report, `unreported_requests` preserves the attempt flag and
dispatch count for each operation in manifest order. These records supply
no verdicts. Only a complete run can pass. Invalid or unsafe artifacts
are withheld. Timing, pacing waits and breakdowns go to stderr. The offline
validator writes no report.

## Evidence format

The embedded [JSON Schema](authorization-measurement-v1.schema.json) is
closed. The validator also checks exact canonical Go JSON bytes with one
trailing LF, a 1 MiB limit, manifest order, alias bindings, assertions,
report accounting, server dispatch counts and all single-run metrics. Keep
the original file intact. Reformatting changes the canonical bytes.

- `corpus_sha256` identifies the ordered manifest, including seed and order.
- For provenance only, render the cases and policy again with port 1 as a
  fixed placeholder and recompute the approval digests. No request goes to
  that port. The live policies bind the actual ephemeral listener.
  `case_bundle_sha256` hashes the JSON array of scenario arrays of base64
  TOML files. `policy_sha256` hashes the JSON array of policy objects.
- `facts_sha256` hashes the compact JSON envelope with the digest cleared and
  metrics zeroed. It detects accidental edits. Authenticating the producer
  requires separate evidence. The validator recomputes totals and verifies
  the ground truth independently.
- Rates retain integer numerators and denominators. Preflight rejections
  contribute only to scenario metrics. A planned deadline stop may include
  a trailing case with `not_run` outcomes even when measurement completed.
- `attempted` records runner budget use. `dispatched_requests` comes from
  server observations. A second loopback listener counts redirect follow-ups
  and forwarded credentials. The bounded-read fixture records the actual
  limit, decoded bytes including any sentinel, and bytes passed to evaluation.

The only enabled profile is `baseline-v1` for `characterization`. The command
rejects promotion to acceptance. The multi-run stability suite (#161), profile
lock, and publication (#162) remain separate. A successful run gives no
release approval or estimate of production accuracy.

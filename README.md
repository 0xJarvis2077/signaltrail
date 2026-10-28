# SignalTrail

SignalTrail is an offline event investigation tool. Its current version imports
JSONL, CSV, logfmt, and RFC 5424 syslog files into an immutable local catalog,
preserves a source digest and line numbers, verifies stored artifacts, profiles
event fields, normalizes them using explicit mappings, and applies quality
rules with quarantine and reproducible reports. Python 3.11 or newer is
required; runtime and build use the standard library only.

```sh
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 ingest examples/events.jsonl --format jsonl
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 list
```

Copy an `artifact_id` from the output to inspect the source evidence, view its
events, profile field shapes, or recheck integrity:

```sh
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 inspect ARTIFACT_ID
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 events ARTIFACT_ID
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 profile ARTIFACT_ID --timestamp-field /time
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 verify ARTIFACT_ID
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 normalize ARTIFACT_ID --config examples/normalize.json
```

Source files are copied to a temporary snapshot before parsing. A malformed
record or exceeded budget aborts the import without publishing a partial
artifact. CSV and logfmt fields remain text; JSONL preserves JSON values.
Logfmt supports quoted values with documented escapes; syslog input is UTF-8,
newline-delimited RFC 5424 version 1 (not binary or multiline wire frames).
The database contains event payloads and should be protected like the original log files.
Profiles expose field names and, when explicitly requested, time ranges.
Normalization creates a new artifact linked to the raw artifact. Its recipe
specifies JSON Pointers, a severity map and an error policy. Timestamps must
include an explicit offset and are converted to UTC; source lines are retained.
The `fail` policy rolls back the whole output on an invalid event, while
`quarantine` records issue codes for downstream review. Use
`replay-normalization NORMALIZED_ID` to recompute in a disposable workspace.
Integer severity values are matched by their decimal string against the explicit
severity map, so syslog priority levels can be mapped without guessing. Boolean
and floating-point severities are rejected.

Before creating an output, `normalize-preview ARTIFACT_ID --config CONFIG`
checks every source event and reports issue counts and bounded line-number
samples. `normalize-compare ARTIFACT_ID --left CONFIG --right CONFIG` compares
two recipes without publishing an artifact. Both commands operate on a single
verified read snapshot and omit event values from their diagnostic samples.

`validate NORMALIZED_ID --config examples/quality.json` checks normalized
events and creates a new `validated` artifact; every source line is marked
accepted or quarantined with rule identifiers and issue codes. `quality-preview`
evaluates rules without publishing; `quality-report VALIDATED_ID` verifies the
saved decisions and reports counts with bounded line-number samples.
`replay-validation VALIDATED_ID` recomputes the decisions in a temporary store.
Upstream normalization is also recomputed before quality processing, so a
report checks the transformation recipe as well as artifact hashes. This incurs
additional reads and temporary disk usage proportional to the input.

`correlate VALIDATED_ID --config examples/correlation.json` groups accepted
events by entity and fixed UTC time window, preserving source line numbers.
Quarantined events never enter groups. Accepted events must have a valid entity
and timestamp. `correlation-preview` is read-only; `correlation-report` and
`replay-correlation` check the saved groups and their lineage. These operations
recompute upstream decisions, so their CPU and temporary disk use increases
with input size. Group and source-line budgets reject oversized investigations
instead of silently dropping evidence.

`alert CORRELATED_ID --config examples/alerts.json` evaluates explicit
severity-count thresholds on each correlated group and creates an `alerted`
artifact. Each alert includes the rule, observed count and threshold alongside
the source group. `alert-preview`, `alert-report` and `replay-alerts` provide
read-only assessment and reproducibility checks. They recheck the full upstream
chain and require additional CPU and temporary disk proportional to its size.

The [architecture](docs/architecture.md) describes the planned investigation
chain. Later stages are not yet available.

## Build and test

```sh
python3 -S -m signaltrail --help
python3 -S -m signaltrail --version
python3 -S -m unittest discover -s tests -v
python3 -S tools/build.py
python3 -S dist/signaltrail.pyz --version
```

The build creates `dist/signaltrail.pyz`, a standalone Python zipapp. It contains
the application package and runs without third-party packages or a network.

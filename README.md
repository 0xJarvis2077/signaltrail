# SignalTrail

SignalTrail is an offline event investigation tool. Its current version imports
JSONL, CSV, logfmt, and RFC 5424 syslog files into an immutable local catalog,
preserves a source digest and line numbers, verifies stored artifacts, profiles
event fields, normalizes them, applies quality rules, correlates events and
evaluates alerts. A self-contained bundle carries the investigation for offline
verification. Python 3.11 or newer is required; runtime and build use the
standard library only.

```sh
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 ingest examples/events.jsonl --format jsonl
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 list
```

`ingest` creates a workspace when needed. Other workspace commands require an
existing initialized database and fail if it is absent or uninitialized.
CLI results are JSON; characters unsupported by the output stream's encoding
are escaped so the decoded values remain unchanged.
If a pipeline consumer closes standard output early, the CLI exits nonzero
without printing a broken-pipe traceback.
Use `list --kind raw` (or another artifact kind) to filter before applying
`--limit` and `--offset`; results remain ordered by artifact ID. Each call reads
one snapshot; separate pages may shift if artifacts are added between calls.

Copy an `artifact_id` from the output to inspect the source evidence, view its
events, profile field shapes, or recheck integrity:

```sh
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 inspect ARTIFACT_ID
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 events ARTIFACT_ID
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 profile ARTIFACT_ID --timestamp-field /time
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 verify ARTIFACT_ID
python3 -S -m signaltrail --db /tmp/signaltrail-demo.sqlite3 normalize ARTIFACT_ID --config examples/normalize.json
```

`inspect` reads metadata without verifying the artifact. Add `--verify` to
check the artifact and its ancestors before returning that metadata; this scans
the stored records and can take longer for large investigations.
Metadata containing duplicate JSON keys is rejected as corrupt, including in
ancestors. Verification hashes the decoded metadata, so equivalent whitespace
and key order changes are not detected as byte-level tampering.

`events` returns at most 1000 records per call. When `truncated` is true,
continue with `events ARTIFACT_ID --after-line LAST_LINE`, using the final
returned event's `line` as `LAST_LINE`; use `--limit` to choose a smaller page.
The cursor is a source line number, so gaps from multiline CSV records are
expected. Each page fully verifies the artifact and its ancestors before reading,
so paging large investigations incurs repeated verification work. Event pages
contain stored values and may be sensitive.

Source files are copied to a temporary snapshot before parsing. A malformed
record or exceeded budget aborts the import without publishing a partial
artifact. CSV and logfmt fields remain text; JSONL numbers with fractions or
exponents use Python binary floating-point and may be rounded. A nonzero JSONL
number that rounds to zero, or a number that overflows, is rejected on import.
To pin the source bytes before importing, add `--sha256 EXPECTED_SHA256` to
`ingest`, using a lowercase digest received independently over a trusted channel.
The digest is checked against the copied snapshot; it does not authenticate the
publisher or replace a digital signature.
To check a recovered source file against a raw artifact's stored digest and
length, run `verify-source RAW_ID SOURCE`. A match checks that stored claim;
it does not authenticate the source or prove that the artifact's records were
parsed from that file. The same source-size limit as ingest applies.
Source paths must be regular files and may not be final-component symbolic
links. Ingest requires `O_NOFOLLOW` and `O_NONBLOCK`; it fails if either is
unavailable.
Before opening a workspace, commands reject file inputs or export destinations
that alias its database or SQLite `-journal`, `-wal` or `-shm` paths. The check
and SQLite's open are separate operations, so do not change those paths or
their parent directories concurrently with the command.
CLI workspace database arguments must be filesystem paths; SQLite `file:` URI
arguments are not supported by the CLI. `ingest` also accepts the process-local
`:memory:` database, which cannot be reopened by a later command.
Logfmt supports quoted values with documented escapes; syslog input is UTF-8,
newline-delimited RFC 5424 version 1 (not binary or multiline wire frames).
The database contains event payloads and should be protected like the original log files.
Profiles expose field names and, when explicitly requested, time ranges.
The timestamp JSON Pointer may address an array element; the field inventory
still does not expand array contents.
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
Both check recorded row and byte totals against the active storage limits before
processing. Integrity verification still scans the artifact to detect tampering.
Configuration paths must resolve to regular files; symbolic links to regular
files are supported. Opening a configuration requires OS support for
`O_NONBLOCK`, and fails when that flag is unavailable.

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

`export-bundle ALERTED_ID /path/to/investigation.zip` exports the selected
alert artifact and its complete ancestor chain. Save the returned `sha256`
separately and give it to the recipient over a trusted channel. On a machine
without the original workspace, run:

```sh
python3 -S -m signaltrail verify-bundle /path/to/investigation.zip --sha256 EXPECTED_SHA256
```

The command validates the archive, database structure and full processing
chain. Without an expected digest it still checks internal
consistency, but cannot authenticate who created the bundle. A digest is not a
digital signature.

Two independently delivered investigations can be compared without either
original workspace:

```sh
python3 -S -m signaltrail compare-bundles BEFORE.zip AFTER.zip --left-sha256 BEFORE_SHA256 --right-sha256 AFTER_SHA256 > comparison.json
python3 -S -m signaltrail verify-comparison BEFORE.zip AFTER.zip comparison.json --left-sha256 BEFORE_SHA256 --right-sha256 AFTER_SHA256
```

The comparison checks both complete bundles, summarizes each processing stage
and reports right-minus-left count differences. It records recipe fingerprints
and reports whether recipes match through each stage, as well as whether each
quality or alert rule's definition changed. The caller chooses the
left/right order; matching recipes do not establish matching populations, time
periods or cause. No source event or entity values are included in the result,
but rule IDs and category labels may be sensitive. The receipt is rechecked by
recomputing the comparison from both bundles, not authenticated as a signature.
Rule fingerprints can also reveal low-entropy settings through guessing and
should be treated as sensitive. For up to 16 investigations, use
`compare-series` with the bundle paths in caller-supplied order; each adjacent
pair is compared. Supply one `--sha256 HASH` per bundle, in order, to pin all
inputs. Save and verify a series comparison using the same ordered bundles:

```sh
python3 -S -m signaltrail compare-series FIRST.zip SECOND.zip THIRD.zip --sha256 FIRST_SHA256 --sha256 SECOND_SHA256 --sha256 THIRD_SHA256 > series.json
python3 -S -m signaltrail verify-series series.json FIRST.zip SECOND.zip THIRD.zip --sha256 FIRST_SHA256 --sha256 SECOND_SHA256 --sha256 THIRD_SHA256
```

`verify-series` revalidates the bundles and recomputes every adjacent comparison;
it does not trust the receipt to identify or authenticate its own inputs.
Path-based bundle verification and comparison require OS support for
`O_NOFOLLOW` and `O_NONBLOCK`; otherwise they fail before opening the input.
This requirement excludes typical Windows Python environments. The stream
verification API remains available when the caller has safely opened a stream.

The bundle contains the original event records and processing configurations in
plaintext. The summary omits event and entity values, but configuration values
may themselves be sensitive. Treat the ZIP and SQLite files like the original
logs. Only the source file's digest and length are retained, not its original
bytes, so the bundle cannot recreate the original file. The exporter requires
an existing parent directory and refuses to overwrite an existing destination.
On macOS,
temporary storage and the destination must be on the same volume and support
file cloning; set `TMPDIR` to a private directory on that volume if necessary.
On Linux the target filesystem must support `O_TMPFILE` and
procfs-backed descriptor links. Other systems and unsupported filesystems fail
safely rather than using a potentially unsafe publication method. If the target
directory is moved during publication, an error can indicate that the package
may remain in the original directory.

The verifier limits the catalog to 128 MiB, the report to 1 MiB, the manifest
to 4 KiB and the ZIP to 130 MiB. Additional per-artifact row and byte limits
apply. Replaying all stages consumes CPU and temporary disk space; budget
violations fail explicitly rather than silently truncating the investigation.

The [architecture](docs/architecture.md) describes the investigation chain;
the [milestones](docs/milestones.md) record historical boundaries and their
verification, the [bundle comparison iteration](docs/iteration-bundle-comparison.md)
records its independent acceptance evidence, and the [roadmap](docs/roadmap.md)
records future work.

## Project map

`signaltrail/ingest` reads bounded source snapshots; `storage` maintains the
artifact catalog; `normalize`, `quality`, `correlation` and `alerts` implement
the four processing stages; `delivery` builds and verifies independent bundles.
`tests` contains behavioral and end-to-end tests, and `tools` contains the
offline builder and historical stage verifier.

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

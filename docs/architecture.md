# SignalTrail architecture

SignalTrail investigates event files on an offline machine. Its intended flow
preserves each stage as an immutable artifact. A stage accepts the previous
stage's artifact identifier, rather than an arbitrary input file, so an
investigator can trace a result back to the bytes originally imported.

The planned chain is:

1. Import JSONL or CSV events into a raw artifact, preserving source identity
   and record locations.
2. Normalize the imported fields into a common event representation.
3. Validate normalized events, separating acceptable and quarantined records.
4. Correlate validated events by entity and time window.
5. Evaluate explicit alert rules against correlation results.
6. Produce a self-contained report with a verifiable provenance chain.

Only the stages actually exposed by the CLI are available. Future stages are
design intentions, not completed features. Stage boundaries are recorded in
Git as the project is developed.

## Boundaries

Input readers treat event files as untrusted: decoding, structural validation
and resource limits belong at that boundary. The storage layer owns artifact
identity, transactional publication and integrity checking. Processing stages
consume typed artifacts and own their transformation rules. The CLI validates
arguments and formats results, while the domain and storage layers remain
usable without a terminal.

The application and its build use the Python standard library. Data remains
local; generated databases and reports may contain sensitive log records and
must be handled as user data.

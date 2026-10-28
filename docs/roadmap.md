# Follow-up work

These are proposed extensions, not completed features. Each item identifies the
current code boundary and a reason it has not been implemented. The existing
offline workflow and its resource limits remain the supported path.

1. **Sign delivery bundles and manage trust keys.** Add an optional signing and
   verification protocol around `signaltrail/delivery/bundle.py` and
   `signaltrail/delivery/verify.py`, including key identification, rotation and
   explicit failure for an untrusted key. This is deferred until the signature
   format, key ownership and distribution process are agreed; a SHA-256 digest
   alone cannot establish who produced a bundle.

2. **Offer a disclosure-controlled export.** Design a separate export contract
   that removes selected sensitive fields while stating which evidence and
   replay guarantees remain available. The owning boundaries are
   `signaltrail/delivery/bundle.py`, `signaltrail/delivery/report.py` and
   `signaltrail/storage/catalog.py`. This is deferred because removing values
   changes artifact identities and can prevent full semantic replay; a policy
   and verifiable provenance model are needed before presenting redaction as a
   safe substitute for the complete bundle.

3. **Support bounded disk-backed uniqueness checks.** Extend
   `signaltrail/quality/rules.py` and its configuration boundary in
   `signaltrail/quality/config.py` with a temporary indexed store for unique
   keys, plus cleanup and failure tests. The current implementation deliberately
   uses bounded in-memory state; disk spill is deferred until expected workloads,
   temporary storage budgets and recovery behavior have been measured.

4. **Add sliding correlation windows.** Extend
   `signaltrail/correlation/config.py`, `signaltrail/correlation/engine.py` and
   the comparison/report interfaces to define window width and step separately.
   This is deferred because one event could belong to several overlapping groups,
   changing source-line accounting, comparison semantics and output budgets. The
   current fixed UTC windows remain the only implemented grouping policy.

5. **Add explicit suppression and alert state.** Extend
   `signaltrail/alerts/config.py`, `signaltrail/alerts/engine.py` and
   `signaltrail/alerts/service.py` with reproducible suppression windows or
   acknowledgement state. This is deferred because the present engine is a
   stateless threshold evaluation; persistence, replay, overlapping rules and the
   distinction between an alert decision and a human acknowledgement need a
   shared contract first.

6. **Handle additional syslog framing and encodings.** Add a source adapter
   around `signaltrail/ingest/reader.py`, `signaltrail/ingest/lines.py` and
   `signaltrail/ingest/syslog.py` for explicit octet-counted framing and a
   documented treatment of non-UTF-8 message bytes. This is deferred because the
   current input boundary is UTF-8, NUL-free and newline-delimited; broadening it
   requires byte-preserving identities and clear malformed-frame limits.

7. **Introduce storage schema migrations and recovery exercises.** Add a
   versioned migration and backup/restore workflow at
   `signaltrail/storage/schema.py` and `signaltrail/storage/catalog.py`, with
   tests for interrupted upgrades and older snapshots. This is deferred because
   the current catalog has one supported schema version and no established
   compatibility policy for a later persistent format.

8. **Add resumable long-running work.** Design persisted checkpoints and a
   cancellation contract for the current synchronous operations in
   `signaltrail/normalize/service.py`, `signaltrail/quality/service.py`,
   `signaltrail/correlation/service.py` and `signaltrail/alerts/service.py`.
   This is deferred because a restart must not publish partial artifacts or
   silently reuse stale inputs; job identity and transactional recovery need to
   be defined before adding a worker process.

## Current handling boundaries

The SQLite workspace contains original event data. Delivery bundles include a
standalone SQLite catalog for the selected lineage, so those bundles also
contain original events and entity values. SignalTrail does not encrypt the catalog or ZIP;
the report does not include event values, but its stored configuration and source
metadata can themselves be sensitive. Handle all of these files accordingly.

The package can be carried to another machine for offline verification using
SignalTrail and Python 3.11+ with SQLite. The independent verifier checks internal
hashes and replays the lineage; an independently obtained expected bundle digest
can detect replacement of the whole archive. Neither check authenticates the
publisher, and verification does not provide a remote synchronization service.
Large investigations are subject to the documented input, in-memory grouping,
catalog and bundle limits; an exceeded limit fails instead of truncating results.

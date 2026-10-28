"""Publish and replay alert assessments of verified event groups."""

import tempfile
from collections.abc import Generator, Iterator
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from typing import Any

from signaltrail.alerts.config import AlertConfig, parse_alert_config
from signaltrail.alerts.engine import AlertEngine
from signaltrail.correlation.report import correlation_report
from signaltrail.storage import Storage

ALERT_VERSION = 1


class AlertServiceError(ValueError):
    """An alert assessment or its recorded recipe cannot be processed."""


def _read_records(
    store: Storage, artifact_id: str, kind: str
) -> Generator[tuple[int, dict[str, Any]], None, None]:
    iterator = store.iterate(artifact_id, kind)
    try:
        yield from iterator
    finally:
        close = getattr(iterator, "close", None)
        if callable(close):
            close()


def evaluate_alerts(store: Storage, correlated_id: str, config: AlertConfig) -> str:
    """Assess every verified group and atomically publish alert decisions.

    Parent validation, upstream semantic replay, and group reads all run inside
    the publication transaction. Any evaluation error rolls back every row.
    The semantic checks may need temporary disk space and multiple input passes.
    """
    if not isinstance(config, AlertConfig):
        raise AlertServiceError("config must be an AlertConfig")
    frozen = parse_alert_config(config.as_dict())
    metadata = {"alert_version": ALERT_VERSION, "config": frozen.as_dict()}

    def assessments() -> Iterator[tuple[int, dict[str, Any]]]:
        # This generator is first advanced inside Storage.store's write
        # transaction, which quality and correlation replay reuse as a snapshot.
        store.verify(correlated_id, "correlated")
        correlation_report(store, correlated_id, sample_limit=0)
        engine = AlertEngine(frozen)
        with closing(_read_records(store, correlated_id, "correlated")) as source:
            for line, group in source:
                # Retain the original group even if a later engine mutates input.
                alerts = engine.evaluate(deepcopy(group))
                yield line, {"group": group, "alerts": alerts}

    return store.store("alerted", correlated_id, metadata, assessments())


def replay_alerts(store: Storage, alerted_id: str) -> dict[str, Any]:
    """Rebuild all parents in a disposable catalog and compare alert identity.

    Source rows and metadata are read from one snapshot, with semantic replay
    of the correlated parent and its ancestors. Temporary data is cleaned on
    success and failure; the original catalog is never written. This operation
    requires extra disk space and repeated passes through the upstream data.
    """
    with store.read_snapshot():
        artifact = store.verify(alerted_id, "alerted")
        metadata = artifact.metadata
        version = metadata.get("alert_version")
        if (
            set(metadata) != {"alert_version", "config"}
            or type(version) is not int
            or version != ALERT_VERSION
            or not isinstance(metadata.get("config"), dict)
        ):
            raise AlertServiceError("alerted artifact has invalid metadata")
        config = parse_alert_config(metadata["config"])
        if artifact.parent_id is None:
            raise AlertServiceError("alerted artifact is missing its correlated parent")
        correlated = store.verify(artifact.parent_id, "correlated")
        correlation_report(store, correlated.id, sample_limit=0)
        if correlated.parent_id is None:
            raise AlertServiceError(
                "correlated artifact is missing its validated parent"
            )
        validated = store.verify(correlated.parent_id, "validated")
        if validated.parent_id is None:
            raise AlertServiceError(
                "validated artifact is missing its normalized parent"
            )
        normalized = store.verify(validated.parent_id, "normalized")
        if normalized.parent_id is None:
            raise AlertServiceError("normalized artifact is missing its raw parent")
        raw = store.verify(normalized.parent_id, "raw")
        with (
            tempfile.TemporaryDirectory(
                prefix="signaltrail-alert-replay-"
            ) as directory,
            Storage(Path(directory) / "replay.sqlite", limits=store.limits) as scratch,
        ):
            with closing(_read_records(store, raw.id, "raw")) as source:
                raw_copy = scratch.store_raw(source, raw.metadata)
            if raw_copy != raw.id:
                raise AlertServiceError("raw artifact changed during replay")
            with closing(_read_records(store, normalized.id, "normalized")) as source:
                normalized_copy = scratch.store(
                    "normalized", raw_copy, normalized.metadata, source
                )
            if normalized_copy != normalized.id:
                raise AlertServiceError("normalized artifact changed during replay")
            with closing(_read_records(store, validated.id, "validated")) as source:
                validated_copy = scratch.store(
                    "validated", normalized_copy, validated.metadata, source
                )
            if validated_copy != validated.id:
                raise AlertServiceError("validated artifact changed during replay")
            with closing(_read_records(store, correlated.id, "correlated")) as source:
                correlated_copy = scratch.store(
                    "correlated", validated_copy, correlated.metadata, source
                )
            if correlated_copy != correlated.id:
                raise AlertServiceError("correlated artifact changed during replay")
            replayed_id = evaluate_alerts(scratch, correlated_copy, config)
    return {
        "alerted_id": alerted_id,
        "correlated_id": correlated.id,
        "replayed_id": replayed_id,
        "matched": replayed_id == alerted_id,
    }

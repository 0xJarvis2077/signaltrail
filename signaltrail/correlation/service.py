"""Publish and replay correlations of verified quality decisions."""

import tempfile
from collections.abc import Generator, Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

from signaltrail.correlation.config import CorrelationConfig, parse_correlation_config
from signaltrail.correlation.engine import CorrelationEngine
from signaltrail.quality.report import quality_report
from signaltrail.storage import Storage

CORRELATION_VERSION = 1


class CorrelationServiceError(ValueError):
    """A correlation or its recorded recipe cannot be processed."""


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


def correlate(store: Storage, validated_id: str, config: CorrelationConfig) -> str:
    """Verify the complete upstream chain and atomically publish event groups.

    The parent and all rows are verified inside the transaction used for
    publication. A failed upstream replay or grouping error leaves no partial
    artifact. Quarantined rows are presented to the engine, which excludes them
    according to its contract.
    """
    if not isinstance(config, CorrelationConfig):
        raise CorrelationServiceError("config must be a CorrelationConfig")
    frozen = parse_correlation_config(config.as_dict())
    metadata = {"correlation_version": CORRELATION_VERSION, "config": frozen.as_dict()}

    def groups() -> Iterator[tuple[int, dict[str, Any]]]:
        # Storage.store starts a write transaction before advancing this
        # generator. quality_report reuses that transaction and checks both the
        # quality decisions and the raw-to-normalized semantic replay.
        store.verify(validated_id, "validated")
        quality_report(store, validated_id, sample_limit=0)
        engine = CorrelationEngine(frozen)
        with closing(_read_records(store, validated_id, "validated")) as source:
            for line, record in source:
                engine.add(line, record)
        yield from engine.finish()

    return store.store("correlated", validated_id, metadata, groups())


def replay_correlation(store: Storage, correlated_id: str) -> dict[str, Any]:
    """Rebuild the entire parent chain in temporary storage and compare IDs.

    All original inputs are read in one snapshot. The original database is
    never written; temporary files are removed on success or failure. Replaying
    prior stages requires extra disk space and repeated passes over input.
    """
    with store.read_snapshot():
        artifact = store.verify(correlated_id, "correlated")
        metadata = artifact.metadata
        version = metadata.get("correlation_version")
        if (
            set(metadata) != {"correlation_version", "config"}
            or type(version) is not int
            or version != CORRELATION_VERSION
            or not isinstance(metadata.get("config"), dict)
        ):
            raise CorrelationServiceError("correlated artifact has invalid metadata")
        config = parse_correlation_config(metadata["config"])
        if artifact.parent_id is None:
            raise CorrelationServiceError(
                "correlated artifact is missing its validated parent"
            )
        validated = store.verify(artifact.parent_id, "validated")
        # Verify saved quality decisions before using them as replay input.
        quality_report(store, validated.id, sample_limit=0)
        if validated.parent_id is None:
            raise CorrelationServiceError(
                "validated artifact is missing its normalized parent"
            )
        normalized = store.verify(validated.parent_id, "normalized")
        if normalized.parent_id is None:
            raise CorrelationServiceError(
                "normalized artifact is missing its raw parent"
            )
        raw = store.verify(normalized.parent_id, "raw")
        with (
            tempfile.TemporaryDirectory(
                prefix="signaltrail-correlation-replay-"
            ) as directory,
            Storage(Path(directory) / "replay.sqlite", limits=store.limits) as scratch,
        ):
            with closing(_read_records(store, raw.id, "raw")) as source:
                raw_copy = scratch.store_raw(source, raw.metadata)
            if raw_copy != raw.id:
                raise CorrelationServiceError("raw artifact changed during replay")
            with closing(_read_records(store, normalized.id, "normalized")) as source:
                normalized_copy = scratch.store(
                    "normalized", raw_copy, normalized.metadata, source
                )
            if normalized_copy != normalized.id:
                raise CorrelationServiceError(
                    "normalized artifact changed during replay"
                )
            with closing(_read_records(store, validated.id, "validated")) as source:
                validated_copy = scratch.store(
                    "validated", normalized_copy, validated.metadata, source
                )
            if validated_copy != validated.id:
                raise CorrelationServiceError(
                    "validated artifact changed during replay"
                )
            replayed_id = correlate(scratch, validated_copy, config)
    return {
        "correlated_id": correlated_id,
        "validated_id": validated.id,
        "replayed_id": replayed_id,
        "matched": replayed_id == correlated_id,
    }

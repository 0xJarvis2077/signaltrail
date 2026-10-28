"""Publish and independently replay quality assessments of normalized events."""

import tempfile
from collections.abc import Generator, Iterator
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from typing import Any

from signaltrail.normalize.service import replay_normalization
from signaltrail.quality.config import QualityConfig, parse_quality_config
from signaltrail.quality.rules import QualityEvaluator
from signaltrail.storage import Storage

QUALITY_VERSION = 1


class QualityServiceError(ValueError):
    """An assessment or its saved recipe cannot be processed."""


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


def _verify_normalized_semantics(store: Storage, normalized_id: str) -> None:
    """Require this normalized artifact to match its raw parent and recipe.

    Call within the caller's read snapshot or publication write transaction.
    Replay uses an isolated temporary store and does not modify the source.
    """
    if not replay_normalization(store, normalized_id)["matched"]:
        raise QualityServiceError("normalized artifact fails normalization replay")


def validate(store: Storage, normalized_id: str, config: QualityConfig) -> str:
    """Assess every input event in one transaction without dropping any row.

    Configuration is copied before use. The evaluator is created once per
    artifact so cross-row rules observe input in source order. A raised error
    rolls back the complete artifact; violations produce quarantined records.
    Before evaluation, the raw parent is copied into a temporary SQLite store
    and normalization is recomputed; this requires additional disk I/O and time.
    """
    if not isinstance(config, QualityConfig):
        raise QualityServiceError("config must be a QualityConfig")
    frozen_config = parse_quality_config(config.as_dict())
    metadata = {"quality_version": QUALITY_VERSION, "config": frozen_config.as_dict()}

    def records() -> Iterator[tuple[int, dict[str, Any]]]:
        # Storage advances this generator under its publication write lock;
        # parent kind and the input data therefore belong to the same snapshot.
        store.verify(normalized_id, "normalized")
        _verify_normalized_semantics(store, normalized_id)
        evaluator = QualityEvaluator(frozen_config)
        with closing(_read_records(store, normalized_id, "normalized")) as source:
            for line, event in source:
                # The output preserves the original normalized event even if a
                # future rule implementation mutates its input accidentally.
                violations = evaluator.check(deepcopy(event))
                yield (
                    line,
                    {
                        "status": "quarantined" if violations else "accepted",
                        "event": event,
                        "violations": violations,
                    },
                )

    return store.store("validated", normalized_id, metadata, records())


def replay_validation(store: Storage, validated_id: str) -> dict[str, Any]:
    """Reassess in an isolated temporary catalog and compare artifact IDs.

    The source normalization is replayed before copying, and the temporary
    validation rechecks it. Both steps require temporary storage and I/O.
    """
    with store.read_snapshot():
        artifact = store.verify(validated_id, "validated")
        version = artifact.metadata.get("quality_version")
        if type(version) is not int or version != QUALITY_VERSION:
            raise QualityServiceError("unsupported quality engine version")
        if artifact.parent_id is None:
            raise QualityServiceError(
                "validated artifact is missing its normalized parent"
            )
        recipe = artifact.metadata.get("config")
        if not isinstance(recipe, dict):
            raise QualityServiceError("validated artifact is missing its configuration")
        config = parse_quality_config(recipe)
        normalized = store.verify(artifact.parent_id, "normalized")
        _verify_normalized_semantics(store, normalized.id)
        if normalized.parent_id is None:
            raise QualityServiceError("normalized artifact is missing its raw parent")
        raw = store.verify(normalized.parent_id, "raw")
        with (
            tempfile.TemporaryDirectory(
                prefix="signaltrail-quality-replay-"
            ) as directory,
            Storage(Path(directory) / "replay.sqlite", limits=store.limits) as scratch,
        ):
            with closing(_read_records(store, raw.id, "raw")) as source:
                raw_copy = scratch.store_raw(source, raw.metadata)
            if raw_copy != raw.id:
                raise QualityServiceError("raw artifact changed during replay")
            with closing(_read_records(store, normalized.id, "normalized")) as source:
                normalized_copy = scratch.store(
                    "normalized", raw_copy, normalized.metadata, source
                )
            if normalized_copy != normalized.id:
                raise QualityServiceError("normalized artifact changed during replay")
            replayed_id = validate(scratch, normalized_copy, config)
    return {
        "validated_id": validated_id,
        "normalized_id": normalized.id,
        "replayed_id": replayed_id,
        "matched": replayed_id == validated_id,
    }

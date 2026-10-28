"""Value-free, bounded correlation previews and replayed reports."""

import hashlib
import tempfile
from collections.abc import Generator
from contextlib import closing
from copy import deepcopy
from itertools import zip_longest
from pathlib import Path
from typing import Any, cast

from signaltrail.correlation.config import CorrelationConfig, parse_correlation_config
from signaltrail.correlation.engine import CorrelationEngine
from signaltrail.correlation.service import CORRELATION_VERSION, CorrelationServiceError
from signaltrail.quality.report import quality_report
from signaltrail.storage import Storage
from signaltrail.storage.encoding import json_bytes

MAX_SAMPLES = 1000


def _limit(value: int) -> None:
    if type(value) is not int or not 0 <= value <= MAX_SAMPLES:
        raise CorrelationServiceError(
            f"sample_limit must be between 0 and {MAX_SAMPLES}"
        )


def _config(value: CorrelationConfig) -> CorrelationConfig:
    if not isinstance(value, CorrelationConfig):
        raise CorrelationServiceError("config must be a CorrelationConfig")
    return parse_correlation_config(value.as_dict())


def _records(
    store: Storage, artifact_id: str, kind: str
) -> Generator[tuple[int, dict[str, Any]], None, None]:
    source = store.iterate(artifact_id, kind)
    try:
        yield from source
    finally:
        close = getattr(source, "close", None)
        if callable(close):
            close()


def _evaluate(
    store: Storage, validated_id: str, config: CorrelationConfig
) -> tuple[dict[str, Any], list[tuple[int, dict[str, Any]]]]:
    """Replay upstream quality and evaluate all accepted inputs in source order."""
    quality = quality_report(store, validated_id, sample_limit=0)
    engine = CorrelationEngine(config)
    with closing(_records(store, validated_id, "validated")) as source:
        for line, record in source:
            engine.add(line, deepcopy(record))
    return quality, engine.finish()


def _summary(
    validated_id: str,
    config: CorrelationConfig,
    quality: dict[str, Any],
    groups: list[tuple[int, dict[str, Any]]],
    sample_limit: int,
) -> dict[str, Any]:
    severity_counts: dict[str, int] = {}
    windows: set[str] = set()
    output_events = 0
    for _line, group in groups:
        windows.add(group["window_start"])
        output_events += group["count"]
        for severity, count in group["severity_counts"].items():
            severity_counts[severity] = severity_counts.get(severity, 0) + count
    if (
        output_events != quality["accepted"]
        or sum(severity_counts.values()) != output_events
        or quality["accepted"] + quality["quarantined"] != quality["event_count"]
    ):
        raise CorrelationServiceError("correlation totals do not match input decisions")
    samples = [line for line, _group in groups[:sample_limit]]
    return {
        "validated_id": validated_id,
        "config_sha256": hashlib.sha256(json_bytes(config.as_dict())).hexdigest(),
        "input_events": quality["event_count"],
        "accepted_events": quality["accepted"],
        "quarantined_events": quality["quarantined"],
        "output_events": output_events,
        "group_count": len(groups),
        "window_count": len(windows),
        "severity_counts": dict(sorted(severity_counts.items())),
        "sample_lines": samples,
        "omitted_samples": len(groups) - len(samples),
    }


def _check_publishable(
    store: Storage,
    config: CorrelationConfig,
    groups: list[tuple[int, dict[str, Any]]],
) -> None:
    """Exercise the exact catalog write constraints in a disposable store.

    Upstream semantics were already checked against the source snapshot. The
    temporary parents are placeholders solely for the foreign-key contract;
    they avoid copying or replaying the original data a second time. Parent ID
    contents do not affect the write limits, and the output metadata/records
    are exactly those that the real publication would supply.
    """
    with (
        tempfile.TemporaryDirectory(
            prefix="signaltrail-correlation-preview-"
        ) as directory,
        Storage(Path(directory) / "preview.sqlite", limits=store.limits) as scratch,
    ):
        raw = scratch.store_raw([], {"source_sha256": "0" * 64, "source_size": 0})
        parent = scratch.store("validated", raw, {}, [])
        scratch.store(
            "correlated",
            parent,
            {"correlation_version": CORRELATION_VERSION, "config": config.as_dict()},
            groups,
        )


def correlation_preview(
    store: Storage,
    validated_id: str,
    config: CorrelationConfig,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Recompute quality and summarize correlation without publishing artifacts.

    Only aggregate counts and selected group-first source line numbers are
    returned. No event content or entity value is returned. The input and every
    stage replay are held in a single SQLite read snapshot; sample truncation
    never truncates processing or the exact aggregate counts.
    """
    _limit(sample_limit)
    frozen = _config(config)
    with store.read_snapshot():
        quality, groups = _evaluate(store, validated_id, frozen)
        _check_publishable(store, frozen, groups)
        return _summary(validated_id, frozen, quality, groups, sample_limit)


def correlation_report(
    store: Storage, correlated_id: str, sample_limit: int = 20
) -> dict[str, Any]:
    """Verify lineage and recompute all groups before producing a summary.

    Hash-consistent but semantically forged group contents are rejected. All
    verification and reads use the same SQLite snapshot. This function writes
    no artifact, though earlier stages replay into temporary storage.
    """
    _limit(sample_limit)
    with store.read_snapshot():
        artifact = store.verify(correlated_id, "correlated")
        if artifact.parent_id is None:
            raise CorrelationServiceError(
                "correlated artifact is missing validated parent"
            )
        metadata = artifact.metadata
        if (
            set(metadata) != {"correlation_version", "config"}
            or type(metadata["correlation_version"]) is not int
            or metadata["correlation_version"] != CORRELATION_VERSION
            or not isinstance(metadata["config"], dict)
        ):
            raise CorrelationServiceError("correlated artifact has invalid metadata")
        frozen = parse_correlation_config(metadata["config"])
        validated_id = artifact.parent_id
        quality, groups = _evaluate(store, validated_id, frozen)
        sentinel = object()
        with closing(_records(store, correlated_id, "correlated")) as saved:
            for expected, actual in zip_longest(groups, saved, fillvalue=sentinel):
                if expected is sentinel or actual is sentinel:
                    raise CorrelationServiceError(
                        "correlated groups do not match evaluation"
                    )
                expected_line, expected_value = cast(
                    tuple[int, dict[str, Any]], expected
                )
                actual_line, actual_value = cast(tuple[int, dict[str, Any]], actual)
                if expected_line != actual_line or json_bytes(
                    expected_value
                ) != json_bytes(actual_value):
                    raise CorrelationServiceError(
                        "correlated groups do not match evaluation"
                    )
        result = _summary(validated_id, frozen, quality, groups, sample_limit)
        result["correlated_id"] = correlated_id
        return result

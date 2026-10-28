"""Bounded, value-free quality summaries and non-publishing previews."""

import hashlib
from collections.abc import Generator
from contextlib import closing
from copy import deepcopy
from itertools import zip_longest
from typing import Any, cast

from signaltrail.quality.config import QualityConfig, parse_quality_config
from signaltrail.quality.rules import QualityEvaluator
from signaltrail.quality.service import (
    QUALITY_VERSION,
    QualityServiceError,
    _verify_normalized_semantics,
)
from signaltrail.storage import Storage
from signaltrail.storage.encoding import json_bytes

MAX_SAMPLES = 1000
MAX_GROUPS = 512
MAX_VIOLATIONS_PER_EVENT = 68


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


def _sample_limit(value: int) -> None:
    if type(value) is not int or not 0 <= value <= MAX_SAMPLES:
        raise QualityServiceError(f"sample_limit must be between 0 and {MAX_SAMPLES}")


def _config(config: QualityConfig) -> QualityConfig:
    if not isinstance(config, QualityConfig):
        raise QualityServiceError("config must be a QualityConfig")
    return parse_quality_config(config.as_dict())


class _Summary:
    def __init__(self, normalized_id: str, config: QualityConfig, sample_limit: int):
        self.normalized_id = normalized_id
        self.config_sha256 = hashlib.sha256(json_bytes(config.as_dict())).hexdigest()
        self.sample_limit = sample_limit
        self.total = 0
        self.accepted = 0
        self.quarantined = 0
        self.samples: list[int] = []
        self.counts: dict[tuple[str, str, str], int] = {}

    def add(self, line: int, violations: list[dict[str, str]]) -> None:
        if (
            not isinstance(violations, list)
            or len(violations) > MAX_VIOLATIONS_PER_EVENT
        ):
            raise QualityServiceError("invalid or excessive quality violations")
        self.total += 1
        if violations:
            self.quarantined += 1
            if len(self.samples) < self.sample_limit:
                self.samples.append(line)
        else:
            self.accepted += 1
        for violation in violations:
            if not isinstance(violation, dict) or set(violation) != {
                "rule_id",
                "field",
                "code",
            }:
                raise QualityServiceError("invalid quality violation")
            values = (violation["rule_id"], violation["field"], violation["code"])
            if any(
                not isinstance(value, str) or not value or len(value) > 256
                for value in values
            ):
                raise QualityServiceError("invalid quality violation")
            if values not in self.counts and len(self.counts) >= MAX_GROUPS:
                raise QualityServiceError("quality report group budget exceeded")
            self.counts[values] = self.counts.get(values, 0) + 1

    def result(self) -> dict[str, Any]:
        return {
            "normalized_id": self.normalized_id,
            "config_sha256": self.config_sha256,
            "event_count": self.total,
            "accepted": self.accepted,
            "quarantined": self.quarantined,
            "violations": [
                {"rule_id": rule_id, "field": field, "code": code, "count": count}
                for (rule_id, field, code), count in sorted(self.counts.items())
            ],
            "sample_lines": self.samples,
            "omitted_samples": self.quarantined - len(self.samples),
        }


def quality_preview(
    store: Storage,
    normalized_id: str,
    config: QualityConfig,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Run every quality rule on a verified snapshot without writing to storage.

    Counts are complete even when sample lines are truncated. The configuration
    fingerprint binds the report to its recipe without echoing enum values;
    rule IDs, field names, issue codes, and source line numbers are exposed.
    Normalization is replayed from raw data in a temporary SQLite store first,
    adding disk I/O and time proportional to the source artifact.
    """
    _sample_limit(sample_limit)
    frozen = _config(config)
    summary = _Summary(normalized_id, frozen, sample_limit)
    evaluator = QualityEvaluator(frozen)
    with store.read_snapshot():
        store.verify(normalized_id, "normalized")
        _verify_normalized_semantics(store, normalized_id)
        with closing(_records(store, normalized_id, "normalized")) as source:
            for line, event in source:
                summary.add(line, evaluator.check(deepcopy(event)))
    return summary.result()


def quality_report(
    store: Storage, validated_id: str, sample_limit: int = 20
) -> dict[str, Any]:
    """Summarize a validated artifact after verifying and replaying its results.

    The parent, validated rows and quality rules are read in one SQLite
    snapshot. A saved event, line number, status, or violation list that differs
    from the prescribed evaluation is rejected even if its storage hash is
    otherwise self-consistent. The normalized parent's semantics are also replayed
    in temporary storage, adding disk I/O; no workspace artifacts are written.
    """
    _sample_limit(sample_limit)
    with store.read_snapshot():
        artifact = store.verify(validated_id, "validated")
        if artifact.parent_id is None:
            raise QualityServiceError(
                "validated artifact is missing its normalized parent"
            )
        metadata = artifact.metadata
        if (
            set(metadata) != {"quality_version", "config"}
            or type(metadata["quality_version"]) is not int
            or metadata["quality_version"] != QUALITY_VERSION
            or not isinstance(metadata["config"], dict)
        ):
            raise QualityServiceError("validated artifact has invalid quality metadata")
        frozen = parse_quality_config(metadata["config"])
        parent_id = artifact.parent_id
        store.verify(parent_id, "normalized")
        _verify_normalized_semantics(store, parent_id)
        evaluator = QualityEvaluator(frozen)
        summary = _Summary(parent_id, frozen, sample_limit)
        sentinel = object()
        with (
            closing(_records(store, parent_id, "normalized")) as parents,
            closing(_records(store, validated_id, "validated")) as validated,
        ):
            for parent_row, validated_row in zip_longest(
                parents, validated, fillvalue=sentinel
            ):
                if parent_row is sentinel or validated_row is sentinel:
                    raise QualityServiceError(
                        "validated rows do not match normalized parent"
                    )
                line, event = cast(tuple[int, dict[str, Any]], parent_row)
                saved_line, saved = cast(tuple[int, dict[str, Any]], validated_row)
                expected = evaluator.check(deepcopy(event))
                if (
                    saved_line != line
                    or not isinstance(saved, dict)
                    or set(saved) != {"status", "event", "violations"}
                    or saved["event"] != event
                    or saved["violations"] != expected
                    or saved["status"] != ("quarantined" if expected else "accepted")
                ):
                    raise QualityServiceError(
                        "validated rows do not match quality evaluation"
                    )
                summary.add(line, expected)
        result = summary.result()
        result["validated_id"] = validated_id
        return result

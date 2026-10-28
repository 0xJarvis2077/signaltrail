"""Bounded deterministic grouping of accepted quality-assessed events."""

import json
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from signaltrail.correlation.config import CorrelationConfig, parse_correlation_config
from signaltrail.normalize.config import LEVELS
from signaltrail.normalize.time import normalize_timestamp
from signaltrail.quality.rules import QualityError, _validate_event

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MICROS_PER_SECOND = 1_000_000
_MAX_VIOLATIONS = 68


class CorrelationError(ValueError):
    """An invalid input or resource limit prevents complete correlation."""


@dataclass
class _Group:
    entity: str
    start: int
    end: int
    source_lines: list[int] = field(default_factory=list)
    severity_counts: dict[str, int] = field(default_factory=dict)


def _validate_record(record: Any) -> tuple[str, dict[str, Any]]:
    if (
        not isinstance(record, dict)
        or len(record) != 3
        or set(record) != {"status", "event", "violations"}
    ):
        raise CorrelationError("invalid quality-assessed record")
    status = record["status"]
    violations = record["violations"]
    if (
        status not in ("accepted", "quarantined")
        or not isinstance(violations, list)
        or len(violations) > _MAX_VIOLATIONS
        or (status == "accepted" and violations)
        or (status == "quarantined" and not violations)
    ):
        raise CorrelationError("invalid quality assessment status or violations")
    for issue in violations:
        if not isinstance(issue, dict) or set(issue) != {"rule_id", "field", "code"}:
            raise CorrelationError("invalid quality violation")
        if any(
            not isinstance(value, str) or not value or len(value) > 256
            for value in issue.values()
        ):
            raise CorrelationError("invalid quality violation")
    try:
        _validate_event(record["event"])
    except QualityError as exc:
        raise CorrelationError("invalid normalized event") from exc
    event = record["event"]
    if status == "accepted" and event["issues"]:
        raise CorrelationError("accepted event has normalization issues")
    return status, event


def _timestamp_micros(value: Any) -> int:
    if not isinstance(value, str):
        raise CorrelationError("accepted event requires a canonical UTC timestamp")
    try:
        canonical = normalize_timestamp(value)
        if canonical != value:
            raise ValueError("not canonical UTC")
        stamp = datetime.fromisoformat(value)
    except (ValueError, OverflowError) as exc:
        raise CorrelationError(
            "accepted event requires a canonical UTC timestamp"
        ) from exc
    delta = stamp - _EPOCH
    return (
        delta.days * 86_400 + delta.seconds
    ) * _MICROS_PER_SECOND + delta.microseconds


def _utc_text(micros: int) -> str:
    try:
        return (
            (_EPOCH + timedelta(microseconds=micros))
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
    except OverflowError as exc:
        raise CorrelationError(
            "correlation window is outside the supported datetime range"
        ) from exc


class CorrelationEngine:
    """One-pass input with bounded groups and deterministic, frozen results.

    Windows are half-open [start, end), aligned to integer Unix epoch seconds.
    Source lines must be strictly increasing even for quarantined events.
    The first finish seals the engine; repeated finish calls return copies.
    """

    def __init__(
        self,
        config: CorrelationConfig,
        *,
        max_events: int = 100_000,
        max_groups: int = 10_000,
        max_entity_bytes: int = 16 * 1024 * 1024,
        max_output_bytes: int = 32 * 1024 * 1024,
    ):
        if not isinstance(config, CorrelationConfig):
            raise CorrelationError("config must be a CorrelationConfig")
        for limit in (max_events, max_groups, max_entity_bytes, max_output_bytes):
            if type(limit) is not int or limit < 1:
                raise CorrelationError("correlation budgets must be positive integers")
        self.config = parse_correlation_config(config.as_dict())
        self.max_events = max_events
        self.max_groups = max_groups
        self.max_entity_bytes = max_entity_bytes
        self.max_output_bytes = max_output_bytes
        self._groups: dict[tuple[str, int], _Group] = {}
        self._last_line = 0
        self._event_count = 0
        self._entity_bytes = 0
        self._result: list[tuple[int, dict[str, Any]]] | None = None

    def add(self, line: int, validated_record: dict) -> None:
        """Consume one assessed row without publishing a partial result."""
        if self._result is not None:
            raise CorrelationError("correlation engine is already finished")
        if type(line) is not int or not self._last_line < line <= 2**63 - 1:
            raise CorrelationError(
                "source lines must be strictly increasing positive integers"
            )
        if self._event_count >= self.max_events:
            raise CorrelationError("correlation event budget exceeded")
        status, event = _validate_record(validated_record)
        if status == "quarantined":
            self._last_line = line
            self._event_count += 1
            return
        entity, severity = event["entity"], event["severity"]
        if not isinstance(entity, str) or not entity.strip():
            raise CorrelationError("accepted event requires a nonempty entity")
        if not isinstance(severity, str) or severity not in LEVELS:
            raise CorrelationError("accepted event requires a canonical severity")
        timestamp = _timestamp_micros(event["timestamp"])
        window = self.config.window_seconds * _MICROS_PER_SECOND
        start = (timestamp // window) * window
        end = start + window
        # Validate both boundaries before modifying any group state.
        _utc_text(start)
        _utc_text(end)
        key = (entity, start)
        group = self._groups.get(key)
        if group is None:
            entity_size = len(entity.encode("utf-8"))
            if len(self._groups) >= self.max_groups:
                raise CorrelationError("correlation group budget exceeded")
            if self._entity_bytes + entity_size > self.max_entity_bytes:
                raise CorrelationError("correlation entity byte budget exceeded")
            group = _Group(entity, start, end)
            self._groups[key] = group
            self._entity_bytes += entity_size
        group.source_lines.append(line)
        group.severity_counts[severity] = group.severity_counts.get(severity, 0) + 1
        self._last_line = line
        self._event_count += 1

    def finish(self) -> list[tuple[int, dict[str, Any]]]:
        """Return groups ordered by first source line and seal this engine."""
        if self._result is None:
            result: list[tuple[int, dict[str, Any]]] = []
            # Account for the complete canonical JSON array, including each
            # source-line number and all brackets and separators.
            size = 2
            if size > self.max_output_bytes:
                raise CorrelationError("correlation output byte budget exceeded")
            for group in self._groups.values():
                value = {
                    "entity": group.entity,
                    "window_start": _utc_text(group.start),
                    "window_end": _utc_text(group.end),
                    "count": len(group.source_lines),
                    "severity_counts": dict(sorted(group.severity_counts.items())),
                    "source_lines": list(group.source_lines),
                }
                encoded = json.dumps(
                    [group.source_lines[0], value],
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                size += len(encoded) + bool(result)
                if size > self.max_output_bytes:
                    raise CorrelationError("correlation output byte budget exceeded")
                result.append((group.source_lines[0], value))
            result.sort(key=lambda item: item[0])
            self._result = result
        return deepcopy(self._result)

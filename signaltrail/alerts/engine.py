"""Evaluate alert thresholds on validated correlation groups."""

from typing import Any

from signaltrail.alerts.config import MAX_COUNT, AlertConfig, parse_alert_config
from signaltrail.correlation.engine import CorrelationError, _timestamp_micros
from signaltrail.normalize.config import LEVELS

_FIELDS = frozenset(
    {"entity", "window_start", "window_end", "count", "severity_counts", "source_lines"}
)
_MICROS_PER_SECOND = 1_000_000


class AlertError(ValueError):
    """A correlation group or alert recipe cannot be safely evaluated."""


def _validate_group(group: Any) -> dict[str, int]:
    if (
        not isinstance(group, dict)
        or len(group) != len(_FIELDS)
        or set(group) != _FIELDS
    ):
        raise AlertError("correlation group has invalid fields")
    entity = group["entity"]
    if (
        not isinstance(entity, str)
        or not entity
        or len(entity) > 4096
        or not entity.strip()
    ):
        raise AlertError("correlation group has invalid entity")
    try:
        if len(entity.encode("utf-8")) > 4096:
            raise AlertError("correlation group entity exceeds byte limit")
    except UnicodeEncodeError as exc:
        raise AlertError("correlation group has invalid entity") from exc
    try:
        start = _timestamp_micros(group["window_start"])
        end = _timestamp_micros(group["window_end"])
    except CorrelationError as exc:
        raise AlertError("correlation group has invalid window") from exc
    width = end - start
    if (
        start % _MICROS_PER_SECOND != 0
        or width % _MICROS_PER_SECOND != 0
        or not _MICROS_PER_SECOND <= width <= 86_400 * _MICROS_PER_SECOND
        or start % width != 0
    ):
        raise AlertError("correlation group has invalid window")
    count = group["count"]
    if type(count) is not int or not 1 <= count <= MAX_COUNT:
        raise AlertError("correlation group has invalid count")
    counts = group["severity_counts"]
    if not isinstance(counts, dict) or not 1 <= len(counts) <= len(LEVELS):
        raise AlertError("correlation group has invalid severity counts")
    total = 0
    for severity, amount in counts.items():
        if (
            not isinstance(severity, str)
            or severity not in LEVELS
            or type(amount) is not int
            or not 1 <= amount <= MAX_COUNT
        ):
            raise AlertError("correlation group has invalid severity counts")
        total += amount
    if total != count:
        raise AlertError("correlation group counts disagree")
    lines = group["source_lines"]
    if not isinstance(lines, list) or len(lines) != count:
        raise AlertError("correlation group has invalid source lines")
    previous = 0
    for line in lines:
        if type(line) is not int or not previous < line <= 2**63 - 1:
            raise AlertError("correlation group has invalid source lines")
        previous = line
    return counts


class AlertEngine:
    """Stateless per-group threshold checks in recipe order."""

    def __init__(self, config: AlertConfig):
        if not isinstance(config, AlertConfig):
            raise AlertError("config must be an AlertConfig")
        self.config = parse_alert_config(config.as_dict())

    def evaluate(self, group: dict) -> list[dict[str, Any]]:
        """Return every matching rule without exposing entity or event values."""
        counts = _validate_group(group)
        alerts = []
        for rule in self.config.rules:
            observed = counts.get(rule.severity, 0)
            if observed >= rule.min_count:
                alerts.append(
                    {
                        "rule_id": rule.id,
                        "level": rule.level,
                        "severity": rule.severity,
                        "observed": observed,
                        "threshold": rule.min_count,
                    }
                )
        return alerts

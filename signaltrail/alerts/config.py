"""Closed, versioned rule configuration for correlated-group alerts."""

import re
from dataclasses import dataclass
from typing import Any

from signaltrail.normalize.config import LEVELS

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_RULE_KEYS = frozenset({"id", "severity", "min_count", "level"})
MAX_RULES = 64
MAX_COUNT = 100_000


class AlertConfigError(ValueError):
    """An alert recipe is malformed or exceeds its resource limits."""


@dataclass(frozen=True)
class AlertRule:
    id: str
    severity: str
    min_count: int
    level: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "min_count": self.min_count,
            "level": self.level,
        }


@dataclass(frozen=True)
class AlertConfig:
    rules: tuple[AlertRule, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"version": 1, "rules": [rule.as_dict() for rule in self.rules]}


def parse_alert_config(data: dict) -> AlertConfig:
    """Validate a closed recipe and preserve the user-specified rule order."""
    if (
        not isinstance(data, dict)
        or len(data) != 2
        or set(data) != {"version", "rules"}
    ):
        raise AlertConfigError("alert config requires exactly version and rules")
    if type(data["version"]) is not int or data["version"] != 1:
        raise AlertConfigError("unsupported alert config version")
    entries = data["rules"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_RULES:
        raise AlertConfigError("alert rules must be a nonempty bounded array")
    ids: set[str] = set()
    rules: list[AlertRule] = []
    for entry in entries:
        if not isinstance(entry, dict) or len(entry) != 4 or set(entry) != _RULE_KEYS:
            raise AlertConfigError(
                "each alert rule must contain exactly its four fields"
            )
        identifier, severity, minimum, level = (
            entry["id"],
            entry["severity"],
            entry["min_count"],
            entry["level"],
        )
        if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
            raise AlertConfigError("alert rule id must be a bounded ASCII identifier")
        if identifier in ids:
            raise AlertConfigError("alert rule ids must be distinct")
        ids.add(identifier)
        if not isinstance(severity, str) or severity not in LEVELS:
            raise AlertConfigError("rule severity must be a canonical severity")
        if not isinstance(level, str) or level not in LEVELS:
            raise AlertConfigError("rule level must be a canonical severity")
        if type(minimum) is not int or not 1 <= minimum <= MAX_COUNT:
            raise AlertConfigError("min_count must be an integer from 1 to 100000")
        rules.append(AlertRule(identifier, severity, minimum, level))
    return AlertConfig(tuple(rules))

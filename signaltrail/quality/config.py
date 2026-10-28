"""Closed, versioned configuration for normalized-event quality rules."""

import re
from dataclasses import dataclass
from typing import Any

FIELDS = frozenset({"timestamp", "severity", "entity", "message"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_SHAPES = {
    "required": frozenset({"id", "op", "field"}),
    "enum": frozenset({"id", "op", "field", "values"}),
    "length": frozenset({"id", "op", "field", "min", "max"}),
    "unique": frozenset({"id", "op", "fields"}),
}


class QualityConfigError(ValueError):
    """The rule configuration is malformed or exceeds its resource budget."""


@dataclass(frozen=True)
class Rule:
    id: str
    op: str
    fields: tuple[str, ...]
    values: tuple[str, ...] = ()
    minimum: int | None = None
    maximum: int | None = None

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"id": self.id, "op": self.op}
        if self.op == "unique":
            result["fields"] = list(self.fields)
        else:
            result["field"] = self.fields[0]
        if self.op == "enum":
            result["values"] = list(self.values)
        if self.op == "length":
            result["min"] = self.minimum
            result["max"] = self.maximum
        return result


@dataclass(frozen=True)
class QualityConfig:
    rules: tuple[Rule, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"version": 1, "rules": [rule.as_dict() for rule in self.rules]}


def _field(value: Any) -> str:
    if not isinstance(value, str) or value not in FIELDS:
        raise QualityConfigError("rule field must name a normalized event field")
    return value


def _enum_values(values: Any) -> tuple[str, ...]:
    if not isinstance(values, list) or not 1 <= len(values) <= 128:
        raise QualityConfigError(
            "enum values must be a nonempty array of at most 128 strings"
        )
    seen: set[str] = set()
    total = 0
    for value in values:
        if not isinstance(value, str) or len(value) > 4096:
            raise QualityConfigError("enum value must be a bounded string")
        try:
            size = len(value.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise QualityConfigError("enum value must be valid Unicode") from exc
        total += size
        if size > 4096 or total > 65_536:
            raise QualityConfigError("enum values exceed byte budget")
        if value in seen:
            raise QualityConfigError("enum values must be distinct")
        seen.add(value)
    return tuple(values)


def parse_quality_config(data: dict) -> QualityConfig:
    """Parse a closed version-1 schema, preserving configured rule order."""
    if not isinstance(data, dict) or set(data) != {"version", "rules"}:
        raise QualityConfigError("quality configuration must contain version and rules")
    if type(data["version"]) is not int or data["version"] != 1:
        raise QualityConfigError("unsupported quality config version")
    entries = data["rules"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 64:
        raise QualityConfigError("rules must contain between 1 and 64 entries")
    ids: set[str] = set()
    parsed: list[Rule] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise QualityConfigError("each rule must be an object")
        op = entry.get("op")
        if not isinstance(op, str) or op not in _SHAPES or set(entry) != _SHAPES[op]:
            raise QualityConfigError("rule has unsupported operation or keys")
        identifier = entry["id"]
        if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
            raise QualityConfigError("rule id must be a bounded ASCII identifier")
        if identifier == "normalization" or identifier in ids:
            raise QualityConfigError("rule id is reserved or duplicated")
        ids.add(identifier)
        if op == "unique":
            fields = entry["fields"]
            if not isinstance(fields, list) or not 1 <= len(fields) <= len(FIELDS):
                raise QualityConfigError(
                    "unique fields must be a nonempty bounded array"
                )
            checked_fields = tuple(_field(field) for field in fields)
            if len(set(checked_fields)) != len(checked_fields):
                raise QualityConfigError("unique fields must be distinct")
            parsed.append(Rule(identifier, op, checked_fields))
            continue
        fields = (_field(entry["field"]),)
        if op == "enum":
            parsed.append(Rule(identifier, op, fields, _enum_values(entry["values"])))
        elif op == "length":
            minimum, maximum = entry["min"], entry["max"]
            if (
                type(minimum) is not int
                or type(maximum) is not int
                or not 0 <= minimum <= maximum <= 65_536
            ):
                raise QualityConfigError(
                    "length bounds must be ordered integers within 0..65536"
                )
            parsed.append(
                Rule(identifier, op, fields, minimum=minimum, maximum=maximum)
            )
        else:
            parsed.append(Rule(identifier, op, fields))
    return QualityConfig(tuple(parsed))

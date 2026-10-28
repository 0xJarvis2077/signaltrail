"""Bounded stateful quality evaluation over normalized records."""

from typing import Any

from signaltrail.quality.config import FIELDS, QualityConfig, parse_quality_config

_ISSUE_CODES = frozenset(
    {
        "missing",
        "null",
        "invalid_type",
        "too_long",
        "invalid_text",
        "invalid_timestamp",
        "unknown_severity",
    }
)
_FIELD_BYTES = {"timestamp": 40, "severity": 256, "entity": 4096, "message": 65_536}


class QualityError(ValueError):
    """Invalid normalized event or exhausted quality evaluation budget."""


def _validate_event(event: Any) -> None:
    if (
        not isinstance(event, dict)
        or len(event) != len(FIELDS) + 1
        or set(event) != FIELDS | {"issues"}
    ):
        raise QualityError("normalized event has an invalid shape")
    for field, limit in _FIELD_BYTES.items():
        value = event[field]
        if value is None:
            continue
        if not isinstance(value, str) or len(value) > limit:
            raise QualityError("normalized event has an invalid field")
        try:
            if len(value.encode("utf-8")) > limit:
                raise QualityError("normalized event field exceeds byte limit")
        except UnicodeEncodeError as exc:
            raise QualityError("normalized event has invalid Unicode") from exc
    issues = event["issues"]
    if not isinstance(issues, list) or len(issues) > len(FIELDS):
        raise QualityError("normalization issues have an invalid shape")
    seen = set()
    for issue in issues:
        if (
            not isinstance(issue, dict)
            or set(issue) != {"field", "code"}
            or not isinstance(issue["field"], str)
            or issue["field"] not in FIELDS
            or not isinstance(issue["code"], str)
            or issue["code"] not in _ISSUE_CODES
            or issue["field"] in seen
            or event[issue["field"]] is not None
            or (issue["code"] == "invalid_timestamp" and issue["field"] != "timestamp")
            or (issue["code"] == "unknown_severity" and issue["field"] != "severity")
        ):
            raise QualityError("normalization issues have an invalid shape")
        seen.add(issue["field"])


class QualityEvaluator:
    """Evaluate in source order; complete unique keys include all prior rows.

    Unique rules reserve each complete key even when this or another rule fails;
    null and empty components report ``incomplete_key`` and are not reserved.
    Limits apply across all unique rules. Failure leaves unique state unchanged
    for the current record and callers must abort the enclosing artifact write.
    """

    def __init__(
        self,
        config: QualityConfig,
        *,
        max_unique_keys: int = 100_000,
        max_unique_bytes: int = 16 * 1024 * 1024,
    ):
        if not isinstance(config, QualityConfig):
            raise QualityError("config must be a QualityConfig")
        for limit in (max_unique_keys, max_unique_bytes):
            if type(limit) is not int or limit < 1:
                raise QualityError("unique budgets must be positive integers")
        self.config = parse_quality_config(config.as_dict())
        self.max_unique_keys = max_unique_keys
        self.max_unique_bytes = max_unique_bytes
        self._keys: dict[str, set[tuple[str, ...]]] = {
            rule.id: set() for rule in self.config.rules if rule.op == "unique"
        }
        self._key_count = 0
        self._key_bytes = 0

    def check(self, event: dict) -> list[dict[str, str]]:
        """Return all issue codes for one event without including field values."""
        _validate_event(event)
        issues = [
            {"rule_id": "normalization", "field": issue["field"], "code": issue["code"]}
            for issue in event["issues"]
        ]
        pending: list[tuple[str, tuple[str, ...], int]] = []
        for rule in self.config.rules:
            field = ",".join(rule.fields)
            values = [event[name] for name in rule.fields]
            code = None
            if rule.op == "unique":
                if any(value is None or value == "" for value in values):
                    code = "incomplete_key"
                else:
                    key = tuple(values)
                    if key in self._keys[rule.id]:
                        code = "duplicate"
                    else:
                        size = sum(len(value.encode("utf-8")) for value in key)
                        pending.append((rule.id, key, size))
            elif rule.op == "required":
                if values[0] is None or values[0] == "":
                    code = "required"
            elif values[0] is None:
                code = "missing_value"
            elif rule.op == "enum" and values[0] not in rule.values:
                code = "not_allowed"
            elif rule.op == "length":
                length = len(values[0])
                assert rule.minimum is not None and rule.maximum is not None
                if length < rule.minimum:
                    code = "too_short"
                elif length > rule.maximum:
                    code = "too_long"
            if code is not None:
                issues.append({"rule_id": rule.id, "field": field, "code": code})
        new_count = self._key_count + len(pending)
        new_bytes = self._key_bytes + sum(size for _, _, size in pending)
        if new_count > self.max_unique_keys or new_bytes > self.max_unique_bytes:
            raise QualityError("unique key budget exceeded")
        for rule_id, key, _ in pending:
            self._keys[rule_id].add(key)
        self._key_count, self._key_bytes = new_count, new_bytes
        return issues

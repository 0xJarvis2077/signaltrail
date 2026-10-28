"""Normalize one event without mutating the raw record or revealing it in issues."""

from typing import TYPE_CHECKING, Any

from signaltrail.normalize.pointer import MissingPointer, resolve_pointer
from signaltrail.normalize.time import normalize_timestamp

if TYPE_CHECKING:
    from signaltrail.normalize.config import NormalizeConfig

_FIELDS = ("timestamp", "severity", "entity", "message")
_TEXT_LIMITS = {"timestamp": 40, "severity": 256, "entity": 4096, "message": 65536}


def normalize_event(raw: dict, line: int, config: "NormalizeConfig") -> dict[str, Any]:
    """Normalize a raw event, retaining exactly one output per input.

    Issues contain only the target field and a stable code, never source data
    or source paths. Missing and explicit null are distinct. An unconfigured
    optional message is returned as null without an issue. Source line remains
    owned by storage rather than being duplicated into the normalized body.
    The caller applies the configured fail/quarantine policy to the issues.
    """
    if not isinstance(raw, dict):
        raise TypeError("raw event must be an object")
    if type(line) is not int or not 0 < line <= 2**63 - 1:
        raise ValueError("source line must be a positive integer")
    result: dict[str, Any] = {name: None for name in _FIELDS}
    issues: list[dict[str, str]] = []
    for name in _FIELDS:
        pointer = getattr(config, name)
        if pointer is None and name == "message":
            continue
        try:
            value = resolve_pointer(raw, pointer)
        except MissingPointer:
            issues.append({"field": name, "code": "missing"})
            continue
        if value is None:
            issues.append({"field": name, "code": "null"})
            continue
        if name == "severity" and type(value) is int:
            # Integers such as RFC 5424 severity are interpreted only through
            # an explicitly configured decimal-string alias. Booleans are not
            # integers for this contract, and huge integer conversion is avoided.
            mapped = (
                config.severity_map.get(str(value))
                if -(2**63) <= value < 2**63
                else None
            )
            if mapped is None:
                issues.append({"field": name, "code": "unknown_severity"})
            else:
                result[name] = mapped
            continue
        if not isinstance(value, str):
            issues.append({"field": name, "code": "invalid_type"})
            continue
        max_bytes = _TEXT_LIMITS[name]
        if len(value) > max_bytes:
            issues.append({"field": name, "code": "too_long"})
            continue
        try:
            size = len(value.encode("utf-8"))
        except UnicodeEncodeError:
            issues.append({"field": name, "code": "invalid_text"})
            continue
        if size > max_bytes:
            issues.append({"field": name, "code": "too_long"})
            continue
        if name == "timestamp":
            try:
                result[name] = normalize_timestamp(value)
            except ValueError:
                issues.append({"field": name, "code": "invalid_timestamp"})
        elif name == "severity":
            severity = config.severity_map.get(value.strip().casefold())
            if severity is None:
                issues.append({"field": name, "code": "unknown_severity"})
            else:
                result[name] = severity
        else:
            result[name] = value
    result["issues"] = issues
    return result

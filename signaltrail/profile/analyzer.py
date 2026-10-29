"""Aggregate field shape without retaining event payloads."""

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from signaltrail.profile.limits import ProfileLimits


class ProfileError(ValueError):
    """Invalid JSON value or profiling resource budget exceeded."""


_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z"
)
_MISSING = object()


def _kind(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, Mapping):
        return "object"
    if isinstance(value, list):
        return "array"
    raise ProfileError("event contains a value outside the JSON data model")


def _pointer(parent: str, key: str) -> str:
    return parent + "/" + key.replace("~", "~0").replace("/", "~1")


def _timestamp(value: object) -> datetime | None:
    if (
        not isinstance(value, str)
        or len(value) > 40
        or not _TIMESTAMP.fullmatch(value)
        or value.endswith("-00:00")
    ):
        return None
    if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        return None
    try:
        timestamp = datetime.fromisoformat(value)
        return timestamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _utc_text(timestamp: datetime | None) -> str | None:
    if timestamp is None:
        return None
    return timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _timestamp_pointer_tokens(
    pointer: str, limits: ProfileLimits
) -> tuple[str, ...] | None:
    """Cache reachable path segments, retaining the original pointer for reports."""
    if pointer.count("/") > limits.max_depth:
        return None
    # Array indices are not part of the text budget, unlike object keys.
    token_limit = max(limits.max_text_bytes, 20)
    tokens = []
    start = 1
    while True:
        end = pointer.find("/", start)
        if end == -1:
            end = len(pointer)
        # A valid escape contracts two characters to one, so even after
        # decoding a longer segment cannot be a key or a valid array index.
        if end - start > 2 * token_limit:
            return None
        token = pointer[start:end].replace("~1", "/").replace("~0", "~")
        if len(token) > token_limit:
            return None
        tokens.append(token)
        if end == len(pointer):
            return tuple(tokens)
        start = end + 1


def _resolve_timestamp(event: Mapping[str, object], tokens: tuple[str, ...]) -> object:
    """Resolve one selected pointer without indexing array fields for profiling."""
    value: object = event
    for token in tokens:
        if isinstance(value, Mapping):
            if token not in value:
                return _MISSING
            value = value[token]
        elif isinstance(value, list):
            if (
                not token
                or not token.isascii()
                or not token.isdecimal()
                or (len(token) > 1 and token.startswith("0"))
                or len(token) > 20
            ):
                return _MISSING
            index = int(token)
            if index >= len(value):
                return _MISSING
            value = value[index]
        else:
            return _MISSING
    return value


@dataclass
class _Field:
    appearances: int = 0
    types: dict[str, int] = field(default_factory=dict)

    def add(self, kind: str) -> None:
        self.appearances += 1
        self.types[kind] = self.types.get(kind, 0) + 1


class _Profiler:
    def __init__(self, limits: ProfileLimits, timestamp_field: str | None) -> None:
        self.limits = limits
        self.timestamp_field = timestamp_field
        self.timestamp_tokens = (
            _timestamp_pointer_tokens(timestamp_field, limits)
            if timestamp_field is not None
            else None
        )
        self.fields: dict[str, _Field] = {}
        self.events = 0
        self.nodes = 0
        self.text_bytes = 0
        self.timestamp_valid = 0
        self.timestamp_invalid = 0
        self.timestamp_min: datetime | None = None
        self.timestamp_max: datetime | None = None

    def _text(self, value: str) -> None:
        remaining = self.limits.max_text_bytes - self.text_bytes
        if len(value) > remaining:
            raise ProfileError("profiling text byte budget exceeded")
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ProfileError("event contains invalid Unicode") from exc
        self.text_bytes += len(encoded)
        if self.text_bytes > self.limits.max_text_bytes:
            raise ProfileError("profiling text byte budget exceeded")

    def _observe_timestamp(self, value: object) -> None:
        if value is None:
            return
        timestamp = _timestamp(value)
        if timestamp is None:
            self.timestamp_invalid += 1
            return
        self.timestamp_valid += 1
        if self.timestamp_min is None or timestamp < self.timestamp_min:
            self.timestamp_min = timestamp
        if self.timestamp_max is None or timestamp > self.timestamp_max:
            self.timestamp_max = timestamp

    def _visit(self, value: object, path: str, depth: int, observe: bool) -> None:
        if depth > self.limits.max_depth:
            raise ProfileError("profiling nesting depth exceeded")
        self.nodes += 1
        if self.nodes > self.limits.max_nodes:
            raise ProfileError("profiling node budget exceeded")
        kind = _kind(value)
        if isinstance(value, float) and not math.isfinite(value):
            raise ProfileError("event contains a non-finite number")
        if (
            isinstance(value, int)
            and not isinstance(value, bool)
            and value.bit_length() > 256
        ):
            raise ProfileError("event contains an integer exceeding the numeric limit")
        if isinstance(value, str):
            self._text(value)
        if observe and path:
            if path not in self.fields:
                if len(self.fields) >= self.limits.max_fields:
                    raise ProfileError("profiling field budget exceeded")
                self.fields[path] = _Field()
            self.fields[path].add(kind)
        if isinstance(value, Mapping):
            for key, child in value.items():
                if not isinstance(key, str):
                    raise ProfileError("event object keys must be strings")
                self._text(key)
                child_path = path
                if observe:
                    if len(path) + len(key) + 1 > self.limits.max_path_bytes:
                        raise ProfileError("profiling field path budget exceeded")
                    child_path = _pointer(path, key)
                    if len(child_path.encode("utf-8")) > self.limits.max_path_bytes:
                        raise ProfileError("profiling field path budget exceeded")
                self._visit(child, child_path, depth + 1, observe)
        elif isinstance(value, list):
            for child in value:
                self._visit(child, path, depth + 1, False)

    def add(self, event: object) -> None:
        if not isinstance(event, Mapping):
            raise ProfileError("each event must be a JSON object")
        if self.events >= self.limits.max_events:
            raise ProfileError("profiling event budget exceeded")
        self.events += 1
        self._visit(event, "", 0, True)
        if self.timestamp_tokens is not None:
            timestamp = _resolve_timestamp(event, self.timestamp_tokens)
            if timestamp is not _MISSING:
                self._observe_timestamp(timestamp)

    def report(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "event_count": self.events,
            "fields": [
                {
                    "path": path,
                    "present": stat.appearances,
                    "missing": self.events - stat.appearances,
                    "presence_rate": stat.appearances / self.events
                    if self.events
                    else 0,
                    "null_count": stat.types.get("null", 0),
                    "types": dict(sorted(stat.types.items())),
                }
                for path, stat in sorted(self.fields.items())
            ],
        }
        if self.timestamp_field is not None:
            result["timestamp"] = {
                "path": self.timestamp_field,
                "valid": self.timestamp_valid,
                "invalid": self.timestamp_invalid,
                "min_utc": _utc_text(self.timestamp_min),
                "max_utc": _utc_text(self.timestamp_max),
            }
        return result


def profile_events(
    events: Iterable[Mapping[str, object]],
    *,
    limits: ProfileLimits | None = None,
    timestamp_field: str | None = None,
) -> dict[str, Any]:
    """Summarize object events in one pass without retaining sample values.

    ``timestamp_field`` is an optional JSON Pointer. Only offset-aware RFC 3339
    timestamps with up to microseconds are included in its UTC range. Missing
    and null timestamps do not count as invalid. String values and field names
    are validated as UTF-8 and subject to a cumulative byte budget. If input is
    invalid or a budget is exceeded, the call raises :class:`ProfileError`
    instead of returning a partial report. Field paths themselves and the
    explicitly requested time range may reveal information about the source.
    """
    if timestamp_field is not None and (
        not isinstance(timestamp_field, str)
        or not timestamp_field.startswith("/")
        or re.search(r"~(?![01])", timestamp_field) is not None
    ):
        raise ValueError("timestamp_field must be a JSON Pointer starting with /")
    profiler = _Profiler(limits or ProfileLimits(), timestamp_field)
    for event in events:
        profiler.add(event)
    return profiler.report()

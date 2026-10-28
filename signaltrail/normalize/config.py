"""Validated, immutable configuration for deterministic event normalization."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from signaltrail.normalize.pointer import pointer_tokens

LEVELS = frozenset({"trace", "debug", "info", "warning", "error", "critical"})
_KEYS = frozenset(
    {
        "version",
        "timestamp",
        "severity",
        "entity",
        "message",
        "severity_map",
        "on_error",
    }
)
_MAX_LEVELS = 128
_MAX_LEVEL_BYTES = 128


class ConfigError(ValueError):
    """Normalization configuration is invalid or exceeds a resource limit."""


@dataclass(frozen=True)
class NormalizeConfig:
    timestamp: str
    severity: str
    entity: str
    message: str | None
    severity_map: Mapping[str, str]
    on_error: str

    def as_dict(self) -> dict[str, Any]:
        """Return canonical JSON-compatible data without mutable shared state."""
        return {
            "version": 1,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "entity": self.entity,
            "message": self.message,
            "severity_map": dict(sorted(self.severity_map.items())),
            "on_error": self.on_error,
        }


def _pointer(value: Any, key: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{key} must be a JSON Pointer string")
    try:
        pointer_tokens(value)
    except ValueError as exc:
        raise ConfigError(f"{key}: {exc}") from exc
    return value


def _level_key(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError("severity map keys must be nonempty unpadded strings")
    if len(value) > _MAX_LEVEL_BYTES:
        raise ConfigError("severity map key exceeds byte limit")
    if value != value.strip():
        raise ConfigError("severity map keys must be nonempty unpadded strings")
    try:
        folded = value.casefold()
        if (
            len(value.encode("utf-8")) > _MAX_LEVEL_BYTES
            or len(folded.encode("utf-8")) > _MAX_LEVEL_BYTES
        ):
            raise ConfigError("severity map key exceeds byte limit")
    except UnicodeEncodeError as exc:
        raise ConfigError("severity map key contains invalid Unicode") from exc
    return folded


def parse_config(data: dict) -> NormalizeConfig:
    """Require a closed version-1 schema and canonicalize severity aliases."""
    if not isinstance(data, dict) or len(data) != len(_KEYS) or set(data) != _KEYS:
        raise ConfigError(
            "normalization config must contain exactly the version-1 keys"
        )
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigError("unsupported normalization config version")
    timestamp = _pointer(data["timestamp"], "timestamp")
    severity = _pointer(data["severity"], "severity")
    entity = _pointer(data["entity"], "entity")
    message = data["message"]
    if message is not None:
        message = _pointer(message, "message")
    aliases = data["severity_map"]
    if not isinstance(aliases, dict) or not 1 <= len(aliases) <= _MAX_LEVELS:
        raise ConfigError("severity_map must be a nonempty, bounded object")
    canonical: dict[str, str] = {}
    for source, target in aliases.items():
        normalized = _level_key(source)
        if normalized in canonical:
            raise ConfigError("severity aliases collide after case folding")
        if not isinstance(target, str) or target not in LEVELS:
            raise ConfigError("severity map values must be canonical severity levels")
        canonical[normalized] = target
    on_error = data["on_error"]
    if not isinstance(on_error, str) or on_error not in {"fail", "quarantine"}:
        raise ConfigError("on_error must be fail or quarantine")
    return NormalizeConfig(
        timestamp,
        severity,
        entity,
        message,
        MappingProxyType(canonical),
        on_error,
    )

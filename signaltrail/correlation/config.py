"""Strict, versioned configuration for fixed-window event correlation."""

from dataclasses import dataclass
from typing import Any


class CorrelationConfigError(ValueError):
    """Invalid or unsupported correlation recipe."""


@dataclass(frozen=True)
class CorrelationConfig:
    window_seconds: int

    def as_dict(self) -> dict[str, int]:
        return {"version": 1, "window_seconds": self.window_seconds}


def parse_correlation_config(data: dict[str, Any]) -> CorrelationConfig:
    """Accept only a closed version-1 recipe with a bounded positive window."""
    if not isinstance(data, dict) or set(data) != {"version", "window_seconds"}:
        raise CorrelationConfigError(
            "correlation config requires exactly version and window_seconds"
        )
    if type(data["version"]) is not int or data["version"] != 1:
        raise CorrelationConfigError("unsupported correlation config version")
    seconds = data["window_seconds"]
    if type(seconds) is not int or not 1 <= seconds <= 86_400:
        raise CorrelationConfigError(
            "window_seconds must be an integer from 1 to 86400"
        )
    return CorrelationConfig(seconds)

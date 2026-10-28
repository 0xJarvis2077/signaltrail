"""Stable values shared by snapshotting, parsers, and their callers."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self


@dataclass(frozen=True)
class ParseLimits:
    max_source_bytes: int = 32 * 1024 * 1024
    max_line_bytes: int = 1024 * 1024
    max_record_bytes: int = 2 * 1024 * 1024
    max_records: int = 100_000
    max_fields: int = 256
    max_field_bytes: int = 65_536
    max_depth: int = 32
    max_nodes: int = 100_000

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True)
class Record:
    line: int
    value: dict[str, Any]


@dataclass(frozen=True)
class SourceSnapshot:
    """A private temporary copy. The caller must call close() when finished."""

    path: Path
    sha256: str
    size: int

    def close(self) -> None:
        self.path.unlink(missing_ok=True)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

"""Resource limits for event profiling."""

from dataclasses import dataclass, fields


@dataclass(frozen=True)
class ProfileLimits:
    """Maximum work accepted by one profiling request.

    ``max_text_bytes`` includes the UTF-8 bytes of keys and string values,
    including values inside arrays. ``max_nodes`` includes each JSON value.
    Object nesting is capped at 64 to keep traversal safely bounded.
    """

    max_events: int = 100_000
    max_fields: int = 1_024
    max_depth: int = 16
    max_nodes: int = 1_000_000
    max_text_bytes: int = 64 * 1024 * 1024
    max_path_bytes: int = 4_096

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{field.name} must be a positive integer")
        if self.max_depth > 64:
            raise ValueError("max_depth cannot exceed 64")

"""Strict, timezone-independent normalization of event timestamps."""

import re
from datetime import UTC, datetime

_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)


def normalize_timestamp(value: str) -> str:
    """Convert a timestamp to UTC with six fractional digits.

    Accept uppercase RFC 3339 syntax with a known offset and at most six
    fractional digits. Unknown offsets (``-00:00``), leap seconds and precision
    that cannot be represented losslessly are rejected. This avoids using the
    host's local timezone or silently rounding event times.

    Raises ValueError with a value-free error on invalid or unrepresentable input.
    """
    if (
        not isinstance(value, str)
        or len(value) > 40
        or not _TIMESTAMP.fullmatch(value)
        or value.endswith("-00:00")
    ):
        raise ValueError("invalid timestamp")
    if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        raise ValueError("invalid timestamp")
    try:
        timestamp = datetime.fromisoformat(value).astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise ValueError("invalid timestamp") from exc
    return timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z")

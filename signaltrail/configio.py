"""Read small, strict JSON configuration files without implicit coercion."""

import json
import os
import stat
from pathlib import Path


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("configuration contains a duplicate key")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise ValueError("configuration contains a non-finite number")


def load_config(path: str | Path, max_bytes: int = 65536) -> dict:
    """Load a bounded UTF-8 JSON object, rejecting duplicate keys and NaN."""
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nonblock:
        raise ValueError("configuration requires O_NONBLOCK for safe file access")
    descriptor = os.open(Path(path), os.O_RDONLY | nonblock)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("configuration must be a regular file")
        stream = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with stream:
        content = stream.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise ValueError("configuration exceeds the byte limit")
    try:
        result = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("configuration must be a UTF-8 JSON object") from exc
    if not isinstance(result, dict):
        raise ValueError("configuration must be a JSON object")
    return result

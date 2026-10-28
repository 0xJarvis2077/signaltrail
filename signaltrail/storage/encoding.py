"""Stable JSON encoding and framed hashing for artifact identities."""

import hashlib
import json
from typing import Any

from signaltrail.storage.errors import InvalidArtifact


def json_bytes(value: Any) -> bytes:
    """Encode JSON without platform-dependent whitespace or non-finite numbers."""
    try:
        pending = [value]
        seen = set()
        while pending:
            item = pending.pop()
            if isinstance(item, (dict, list)):
                if id(item) in seen:
                    # JSON has no object identity. A repeated container is safe
                    # to serialize but must not be traversed indefinitely.
                    continue
                seen.add(id(item))
            if isinstance(item, dict):
                if any(not isinstance(key, str) for key in item):
                    raise InvalidArtifact("JSON object keys must be strings")
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
            elif item is not None and type(item) not in (str, int, float, bool):
                raise InvalidArtifact("value must contain only JSON types")
        return json.dumps(
            value, sort_keys=True, ensure_ascii=False, allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise InvalidArtifact("value must be finite UTF-8 JSON") from exc


def frame(hasher: Any, data: bytes) -> None:
    """Hash a length-prefixed field, preventing concatenation ambiguity."""
    hasher.update(len(data).to_bytes(8, "big"))
    hasher.update(data)


def start_hash(kind: str, parent_id: str | None, metadata_bytes: bytes) -> Any:
    hasher = hashlib.sha256()
    frame(hasher, b"signaltrail-artifact-v1")
    frame(hasher, kind.encode("utf-8"))
    frame(hasher, (parent_id or "").encode("ascii"))
    frame(hasher, metadata_bytes)
    return hasher


def hash_row(hasher: Any, line: int, data: bytes) -> None:
    frame(hasher, str(line).encode("ascii"))
    frame(hasher, data)

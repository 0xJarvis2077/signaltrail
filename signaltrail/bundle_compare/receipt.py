"""Bounded, unambiguous JSON receipts for independent comparison replay."""

import json
import os
from pathlib import Path
import stat
from typing import Any

MAX_RECEIPT_BYTES = 2 * 1024 * 1024


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("comparison receipt contains duplicate keys")
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    raise ValueError("comparison receipt contains non-finite numbers")


def _invalid_float(_: str) -> None:
    raise ValueError("comparison receipt must not contain floating-point numbers")


def read_receipt(path: Path) -> dict[str, Any]:
    """Read a bounded UTF-8 JSON object from a regular, non-symlink file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("comparison receipt must be a regular file")
        stream = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with stream:
        data = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(data) > MAX_RECEIPT_BYTES:
        raise ValueError("comparison receipt exceeds byte limit")
    try:
        result = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_object,
            parse_constant=_invalid_constant,
            parse_float=_invalid_float,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("comparison receipt must be a UTF-8 JSON object") from exc
    if type(result) is not dict:
        raise ValueError("comparison receipt must be a JSON object")
    return result


def _canonical(value: dict[str, Any]) -> bytes:
    try:
        result = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise ValueError("comparison receipt is not finite JSON") from exc
    if len(result) > MAX_RECEIPT_BYTES:
        raise ValueError("comparison receipt exceeds byte limit")
    return result


def same_receipt(supplied: dict[str, Any], recomputed: dict[str, Any]) -> bool:
    """Compare JSON types as well as values; booleans are not integers."""
    return _canonical(supplied) == _canonical(recomputed)

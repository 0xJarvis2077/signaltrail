"""Checks applied to parsed JSON values without changing their contents."""

import math
from typing import Any

from signaltrail.ingest.contracts import ParseLimits
from signaltrail.ingest.errors import InputFormatError, InputLimitError


def validate_value(value: Any, limits: ParseLimits, line: int) -> None:
    stack = [(value, 1)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > limits.max_nodes:
            raise InputLimitError(f"line {line}: max_nodes exceeded")
        if depth > limits.max_depth:
            raise InputLimitError(f"line {line}: max_depth exceeded")
        if isinstance(current, dict):
            if len(current) > limits.max_fields:
                raise InputLimitError(f"line {line}: max_fields exceeded")
            for key, child in current.items():
                validate_text(key, limits, line)
                stack.append((child, depth + 1))
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
        elif isinstance(current, str):
            validate_text(current, limits, line)
        elif isinstance(current, float) and not math.isfinite(current):
            raise InputFormatError(f"line {line}: non-finite number is not allowed")


def validate_text(value: str, limits: ParseLimits, line: int) -> None:
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise InputFormatError(f"line {line}: invalid Unicode scalar") from exc
    if size > limits.max_field_bytes:
        raise InputLimitError(f"line {line}: max_field_bytes exceeded")

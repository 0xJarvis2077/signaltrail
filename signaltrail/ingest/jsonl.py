"""Strict JSON Lines reader."""

import json
from collections.abc import Iterator
from typing import Any

from signaltrail.ingest.contracts import ParseLimits, Record
from signaltrail.ingest.errors import InputFormatError, InputLimitError
from signaltrail.ingest.lines import BoundedLines
from signaltrail.ingest.validation import validate_value


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    raise ValueError("non-finite number")


def _float(text: str) -> float:
    value = float(text)
    # Check the significand, not the exponent: 0e-999 is still exactly zero.
    significand = text.lower().split("e", 1)[0]
    if value == 0.0 and any(digit in "123456789" for digit in significand):
        raise ValueError("floating-point underflow to zero")
    return value


def read_jsonl(lines: BoundedLines, limits: ParseLimits) -> Iterator[Record]:
    count = 0
    while True:
        lines.start_record()
        try:
            text = next(lines)
        except StopIteration:
            return
        line = lines.line
        count += 1
        if count > limits.max_records:
            raise InputLimitError(f"line {line}: max_records exceeded")
        try:
            value = json.loads(
                text,
                object_pairs_hook=_object,
                parse_constant=_invalid_constant,
                parse_float=_float,
            )
        except (ValueError, RecursionError) as exc:
            raise InputFormatError(f"line {line}: invalid JSON object: {exc}") from exc
        if not isinstance(value, dict):
            raise InputFormatError(f"line {line}: expected a JSON object")
        validate_value(value, limits, line)
        yield Record(line, value)

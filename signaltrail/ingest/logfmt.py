"""Parse a documented, lossless subset of line-oriented logfmt.

Each nonempty line contains whitespace-separated ``key=value`` pairs. Keys
use ASCII letters, digits, ``_``, ``-`` and ``.``; values remain strings.
Quoted values support ``\\``, ``\"``, ``\n``, ``\r`` and ``\t`` escapes.
Duplicate keys, bare keys, unexpected quotes and unsupported escapes fail.
The transport is UTF-8 text and cannot carry literal multi-line values.
"""

import re
from collections.abc import Iterator

from signaltrail.ingest.contracts import ParseLimits, Record
from signaltrail.ingest.errors import InputFormatError, InputLimitError
from signaltrail.ingest.lines import BoundedLines
from signaltrail.ingest.validation import validate_value

_KEY = re.compile(r"[A-Za-z0-9_.-]+\Z")
_ESCAPES = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t"}


def _parse_line(text: str, limits: ParseLimits, line: int) -> dict[str, str]:
    result: dict[str, str] = {}
    index, length = 0, len(text)
    while index < length:
        while index < length and text[index] in " \t":
            index += 1
        if index == length:
            break
        start = index
        while index < length and text[index] not in "= \t":
            index += 1
        key = text[start:index]
        if not _KEY.fullmatch(key) or index == length or text[index] != "=":
            raise InputFormatError(f"line {line}: invalid logfmt key or missing equals")
        if key in result:
            raise InputFormatError(f"line {line}: duplicate logfmt key")
        if len(result) >= limits.max_fields:
            raise InputLimitError(f"line {line}: max_fields exceeded")
        index += 1
        if index < length and text[index] == '"':
            index += 1
            characters: list[str] = []
            while index < length and text[index] != '"':
                char = text[index]
                if char == "\\":
                    index += 1
                    if index == length or text[index] not in _ESCAPES:
                        raise InputFormatError(f"line {line}: invalid logfmt escape")
                    char = _ESCAPES[text[index]]
                elif ord(char) < 32 or ord(char) == 127:
                    raise InputFormatError(f"line {line}: invalid control character")
                characters.append(char)
                index += 1
            if index == length:
                raise InputFormatError(f"line {line}: unterminated logfmt quote")
            index += 1
            if index < length and text[index] not in " \t":
                raise InputFormatError(
                    f"line {line}: expected whitespace after quoted value"
                )
            value = "".join(characters)
        else:
            start = index
            while index < length and text[index] not in " \t":
                if (
                    text[index] in '\\"'
                    or ord(text[index]) < 32
                    or ord(text[index]) == 127
                ):
                    raise InputFormatError(
                        f"line {line}: invalid unquoted logfmt value"
                    )
                index += 1
            value = text[start:index]
        result[key] = value
    if not result:
        raise InputFormatError(f"line {line}: empty logfmt record")
    validate_value(result, limits, line)
    return result


def read_logfmt(lines: BoundedLines, limits: ParseLimits) -> Iterator[Record]:
    """Yield original-line-numbered logfmt records from a verified snapshot."""
    count = 0
    while True:
        lines.start_record()
        try:
            text = next(lines)
        except StopIteration:
            return
        count += 1
        if count > limits.max_records:
            raise InputLimitError(f"line {lines.line}: max_records exceeded")
        if text.endswith("\n"):
            text = text[:-1].removesuffix("\r")
        yield Record(lines.line, _parse_line(text, limits, lines.line))

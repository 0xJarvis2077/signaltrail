"""Parse newline-delimited UTF-8 RFC 5424 version 1 syslog messages.

The transport uses the existing UTF-8, NUL-free line reader; arbitrary binary
MSG and multi-line wire framing are therefore outside this adapter. HEADER and
STRUCTURED-DATA follow RFC 5424. Repeated SD parameters retain their order.
An absent MSG is ``None`` and an explicitly empty MSG is ``""``.
Registered SD-ID names are not checked against the IANA registry.
"""

import re
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from signaltrail.ingest.contracts import ParseLimits, Record
from signaltrail.ingest.errors import InputFormatError, InputLimitError
from signaltrail.ingest.lines import BoundedLines
from signaltrail.ingest.validation import validate_value

_HEADER = re.compile(r"<([0-9]{1,3})>1 ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) (.*)\Z")
_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)


def _ascii_header(value: str, maximum: int, line: int) -> str | None:
    if value == "-":
        return None
    if len(value) > maximum or not value or any(not 33 <= ord(c) <= 126 for c in value):
        raise InputFormatError(f"line {line}: invalid syslog header field")
    return value


def _name(value: str, line: int) -> str:
    if not 1 <= len(value) <= 32 or any(
        not 33 <= ord(c) <= 126 or c in '=]"' for c in value
    ):
        raise InputFormatError(f"line {line}: invalid syslog structured data name")
    return value


def _sd_id(value: str, line: int) -> str:
    _name(value, line)
    if "@" in value:
        prefix, separator, enterprise = value.partition("@")
        if (
            not prefix
            or not separator
            or not enterprise.isascii()
            or not enterprise.isdigit()
        ):
            raise InputFormatError(f"line {line}: invalid syslog enterprise SD-ID")
    return value


def _timestamp(value: str, line: int) -> str | None:
    if value == "-":
        return None
    if not _TIME.fullmatch(value):
        raise InputFormatError(f"line {line}: invalid syslog timestamp")
    if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        raise InputFormatError(f"line {line}: invalid syslog timestamp offset")
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise InputFormatError(f"line {line}: invalid syslog timestamp") from exc
    return value


def _structured(
    text: str, limits: ParseLimits, line: int
) -> tuple[list[dict[str, Any]], str | None]:
    if text.startswith("-"):
        if len(text) > 1 and text[1] != " ":
            raise InputFormatError(f"line {line}: invalid syslog structured data")
        return [], text[2:] if len(text) > 1 else None
    if not text.startswith("["):
        raise InputFormatError(f"line {line}: missing syslog structured data")
    index, elements, seen = 0, [], set()
    while index < len(text) and text[index] == "[":
        index += 1
        start = index
        while index < len(text) and text[index] not in " ]":
            index += 1
        name = _sd_id(text[start:index], line)
        if name in seen:
            raise InputFormatError(f"line {line}: duplicate syslog SD-ID")
        seen.add(name)
        if len(seen) > limits.max_fields:
            raise InputLimitError(f"line {line}: max_fields exceeded")
        params = []
        while index < len(text) and text[index] == " ":
            index += 1
            start = index
            while index < len(text) and text[index] not in "= ]":
                index += 1
            key = _name(text[start:index], line)
            if index + 1 >= len(text) or text[index : index + 2] != '="':
                raise InputFormatError(f"line {line}: invalid syslog SD parameter")
            index += 2
            chars = []
            while index < len(text) and text[index] != '"':
                char = text[index]
                if char == "]":
                    raise InputFormatError(f"line {line}: unescaped ] in SD parameter")
                if char == "\\" and index + 1 < len(text) and text[index + 1] in '\\"]':
                    index += 1
                    char = text[index]
                chars.append(char)
                index += 1
            if index == len(text):
                raise InputFormatError(f"line {line}: unterminated syslog SD parameter")
            index += 1
            params.append({"name": key, "value": "".join(chars)})
            if len(params) > limits.max_fields:
                raise InputLimitError(f"line {line}: max_fields exceeded")
        if index >= len(text) or text[index] != "]":
            raise InputFormatError(f"line {line}: unterminated syslog SD element")
        index += 1
        elements.append({"id": name, "params": params})
    if index < len(text) and text[index] != " ":
        raise InputFormatError(f"line {line}: invalid syslog message separator")
    return elements, text[index + 1 :] if index < len(text) else None


def _parse_line(text: str, limits: ParseLimits, line: int) -> dict[str, Any]:
    match = _HEADER.fullmatch(text)
    if not match:
        raise InputFormatError(f"line {line}: invalid syslog header")
    pri, stamp, host, app, proc, msgid, rest = match.groups()
    if (len(pri) > 1 and pri.startswith("0")) or int(pri) > 191:
        raise InputFormatError(f"line {line}: invalid syslog priority")
    priority = int(pri)
    elements, message = _structured(rest, limits, line)
    value = {
        "priority": priority,
        "facility": priority // 8,
        "severity": priority % 8,
        "timestamp": _timestamp(stamp, line),
        "hostname": _ascii_header(host, 255, line),
        "app_name": _ascii_header(app, 48, line),
        "procid": _ascii_header(proc, 128, line),
        "msgid": _ascii_header(msgid, 32, line),
        "structured_data": elements,
        "message": message,
    }
    validate_value(value, limits, line)
    return value


def read_syslog(lines: BoundedLines, limits: ParseLimits) -> Iterator[Record]:
    """Yield original-line-numbered RFC 5424 messages from a verified snapshot."""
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

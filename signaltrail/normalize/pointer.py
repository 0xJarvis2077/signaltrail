"""Bounded RFC 6901 JSON Pointer validation and lookup."""

from typing import Any


class MissingPointer(LookupError):
    """The pointer is valid but does not identify a value in this document."""


MAX_POINTER_BYTES = 1024
MAX_POINTER_DEPTH = 32
MAX_TOKEN_BYTES = 256


def _utf8_size(text: str) -> int:
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("JSON Pointer contains invalid Unicode") from exc


def pointer_tokens(pointer: str) -> tuple[str, ...]:
    """Validate a JSON Pointer and return its decoded reference tokens."""
    if not isinstance(pointer, str):
        raise ValueError("JSON Pointer must be a string")  # noqa: TRY004
    if len(pointer) > MAX_POINTER_BYTES or _utf8_size(pointer) > MAX_POINTER_BYTES:
        raise ValueError("JSON Pointer exceeds byte limit")
    if pointer == "":
        return ()
    if not pointer.startswith("/"):
        raise ValueError("JSON Pointer must be empty or start with /")
    segments = pointer[1:].split("/")
    if len(segments) > MAX_POINTER_DEPTH:
        raise ValueError("JSON Pointer exceeds depth limit")
    tokens = []
    for segment in segments:
        chars = []
        position = 0
        while position < len(segment):
            char = segment[position]
            if char == "~":
                position += 1
                if position == len(segment) or segment[position] not in "01":
                    raise ValueError("invalid JSON Pointer escape")
                char = "~" if segment[position] == "0" else "/"
            chars.append(char)
            position += 1
        token = "".join(chars)
        if _utf8_size(token) > MAX_TOKEN_BYTES:
            raise ValueError("JSON Pointer token exceeds byte limit")
        tokens.append(token)
    return tuple(tokens)


def resolve_pointer(event: Any, pointer: str) -> Any:
    """Return the addressed value, preserving null and rejecting missing paths.

    Array indexes use canonical nonnegative decimal syntax. A malformed index,
    scalar traversal, absent key, or out-of-range index raises MissingPointer.
    The empty pointer identifies the complete document.
    """
    value = event
    for token in pointer_tokens(pointer):
        if isinstance(value, dict):
            if token not in value:
                raise MissingPointer(pointer)
            value = value[token]
        elif isinstance(value, list):
            if (
                not token
                or not token.isascii()
                or not token.isdecimal()
                or (len(token) > 1 and token.startswith("0"))
                or len(token) > 20
            ):
                raise MissingPointer(pointer)
            index = int(token)
            if index >= len(value):
                raise MissingPointer(pointer)
            value = value[index]
        else:
            raise MissingPointer(pointer)
    return value

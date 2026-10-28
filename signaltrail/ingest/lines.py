"""Bounded line iteration with byte-accurate snapshot verification."""

import hashlib
from collections.abc import Iterator
from typing import BinaryIO

from signaltrail.ingest.contracts import ParseLimits, SourceSnapshot
from signaltrail.ingest.errors import InputFormatError, InputLimitError


class BoundedLines(Iterator[str]):
    def __init__(self, stream: BinaryIO, snapshot: SourceSnapshot, limits: ParseLimits):
        self.stream = stream
        self.snapshot = snapshot
        self.limits = limits
        self.digest = hashlib.sha256()
        self.size = 0
        self.line = 0
        self.record_bytes = 0
        self.complete = False

    def start_record(self) -> None:
        self.record_bytes = 0

    def __iter__(self) -> "BoundedLines":
        return self

    def __next__(self) -> str:
        raw = self.stream.readline(self.limits.max_line_bytes + 1)
        if not raw:
            self.complete = True
            if (
                self.size != self.snapshot.size
                or self.digest.hexdigest() != self.snapshot.sha256
            ):
                raise InputFormatError("source snapshot changed while parsing")
            raise StopIteration
        self.line += 1
        self.size += len(raw)
        self.record_bytes += len(raw)
        if len(raw) > self.limits.max_line_bytes:
            raise InputLimitError(f"line {self.line}: max_line_bytes exceeded")
        if self.size > self.limits.max_source_bytes:
            raise InputLimitError(f"line {self.line}: max_source_bytes exceeded")
        if self.record_bytes > self.limits.max_record_bytes:
            raise InputLimitError(f"line {self.line}: max_record_bytes exceeded")
        self.digest.update(raw)
        try:
            text = raw.decode("utf-8-sig" if self.line == 1 else "utf-8")
        except UnicodeDecodeError as exc:
            raise InputFormatError(f"line {self.line}: invalid UTF-8") from exc
        if "\x00" in text:
            raise InputFormatError(f"line {self.line}: NUL byte is not allowed")
        return text

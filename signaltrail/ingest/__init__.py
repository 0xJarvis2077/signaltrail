"""Bounded input snapshots and streaming JSONL/CSV record readers."""

from signaltrail.ingest.contracts import ParseLimits, Record, SourceSnapshot
from signaltrail.ingest.errors import IngestError, InputFormatError, InputLimitError
from signaltrail.ingest.reader import parse_source
from signaltrail.ingest.snapshot import open_source

__all__ = [
    "IngestError",
    "InputFormatError",
    "InputLimitError",
    "ParseLimits",
    "Record",
    "SourceSnapshot",
    "open_source",
    "parse_source",
]

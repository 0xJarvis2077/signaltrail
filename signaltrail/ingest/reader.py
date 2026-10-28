"""Public format selection for verified temporary snapshots."""

from collections.abc import Iterator

from signaltrail.ingest.contracts import ParseLimits, Record, SourceSnapshot
from signaltrail.ingest.csv import read_csv
from signaltrail.ingest.errors import InputFormatError
from signaltrail.ingest.jsonl import read_jsonl
from signaltrail.ingest.lines import BoundedLines
from signaltrail.ingest.logfmt import read_logfmt
from signaltrail.ingest.syslog import read_syslog


def parse_source(
    snapshot: SourceSnapshot, format: str, limits: ParseLimits
) -> Iterator[Record]:
    """Read records, verifying the snapshot digest when iteration reaches EOF.

    Consumers that publish durable results must exhaust the iterator before
    committing, so a changed snapshot or late input error aborts publication.
    """
    readers = {"csv": read_csv, "jsonl": read_jsonl, "logfmt": read_logfmt, "syslog": read_syslog}
    if format not in readers:
        raise InputFormatError(f"unsupported source format: {format}")
    try:
        with snapshot.path.open("rb") as stream:
            lines = BoundedLines(stream, snapshot, limits)
            yield from readers[format](lines, limits)
    except OSError as exc:
        raise InputFormatError("cannot read source snapshot") from exc

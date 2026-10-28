"""Strict CSV reader preserving all fields as text."""

import csv
from collections.abc import Iterator

from signaltrail.ingest.contracts import ParseLimits, Record
from signaltrail.ingest.errors import InputFormatError, InputLimitError
from signaltrail.ingest.lines import BoundedLines
from signaltrail.ingest.validation import validate_text


def read_csv(lines: BoundedLines, limits: ParseLimits) -> Iterator[Record]:
    # The stdlib reader also applies a process-wide character limit. A UTF-8
    # byte budget no greater than that character limit cannot admit a field
    # which the reader then unexpectedly rejects. Do not mutate global state:
    # other parsers in this process may be running concurrently.
    if limits.max_field_bytes > csv.field_size_limit():
        raise InputLimitError(
            "CSV max_field_bytes exceeds the process csv.field_size_limit; "
            "lower the configured budget"
        )
    reader = csv.reader(lines, strict=True)
    lines.start_record()
    try:
        header = next(reader)
    except StopIteration as exc:
        raise InputFormatError("CSV source has no header") from exc
    except csv.Error as exc:
        raise InputFormatError(f"line {lines.line}: invalid CSV: {exc}") from exc
    if (
        not header
        or any(not field for field in header)
        or len(set(header)) != len(header)
    ):
        raise InputFormatError("CSV header must contain unique, nonempty field names")
    if len(header) > limits.max_fields:
        raise InputLimitError("CSV header: max_fields exceeded")
    for field in header:
        validate_text(field, limits, 1)
    count = 0
    while True:
        first_line = lines.line + 1
        lines.start_record()
        try:
            fields = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:
            raise InputFormatError(f"line {first_line}: invalid CSV: {exc}") from exc
        count += 1
        if count > limits.max_records:
            raise InputLimitError(f"line {first_line}: max_records exceeded")
        if len(fields) != len(header):
            raise InputFormatError(
                f"line {first_line}: CSV field count differs from header"
            )
        for field in fields:
            validate_text(field, limits, first_line)
        yield Record(first_line, dict(zip(header, fields)))

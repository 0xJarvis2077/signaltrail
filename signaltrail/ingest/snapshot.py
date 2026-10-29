"""Copy source bytes once to a bounded private temporary snapshot."""

import hashlib
import os
import tempfile
from pathlib import Path

from signaltrail.ingest.contracts import ParseLimits, SourceSnapshot
from signaltrail.ingest.errors import IngestError, InputLimitError
from signaltrail.safeio import SafeInputError, open_regular_input


def open_source(path: str | Path, limits: ParseLimits) -> SourceSnapshot:
    """Snapshot a regular file; the digest identifies the bytes actually copied.

    A caller may compare the digest with an independently obtained expected value
    if the input must be pinned to a particular upstream version.
    """
    source = Path(path)
    try:
        stream = open_regular_input(source, "source")
    except SafeInputError as exc:
        raise IngestError(str(exc)) from exc
    except OSError as exc:
        raise IngestError(f"cannot open source: {source.name}") from exc
    staging_name: str | None = None
    try:
        with stream:
            output_fd, staging_name = tempfile.mkstemp(prefix="signaltrail-source-")
            try:
                output = os.fdopen(output_fd, "wb")
            except BaseException:
                os.close(output_fd)
                raise
            with output:
                staging = Path(staging_name)
                digest = hashlib.sha256()
                size = 0
                while block := stream.read(
                    min(65536, limits.max_source_bytes - size + 1)
                ):
                    size += len(block)
                    if size > limits.max_source_bytes:
                        raise InputLimitError("source exceeds max_source_bytes")
                    digest.update(block)
                    output.write(block)
            return SourceSnapshot(staging, digest.hexdigest(), size)
    except BaseException:
        if staging_name is not None:
            try:
                os.unlink(staging_name)
            except FileNotFoundError:
                pass
        raise

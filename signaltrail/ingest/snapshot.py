"""Copy source bytes once to a bounded private temporary snapshot."""

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from signaltrail.ingest.contracts import ParseLimits, SourceSnapshot
from signaltrail.ingest.errors import IngestError, InputLimitError


def open_source(path: str | Path, limits: ParseLimits) -> SourceSnapshot:
    """Snapshot a regular file; the digest identifies the bytes actually copied.

    A caller may compare the digest with an independently obtained expected value
    if the input must be pinned to a particular upstream version.
    """
    source = Path(path)
    # Opening a FIFO without O_NONBLOCK could hang before we can reject it.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise IngestError(f"cannot open source: {source.name}") from exc
    try:
        regular = stat.S_ISREG(os.fstat(descriptor).st_mode)
    except BaseException:
        os.close(descriptor)
        raise
    if not regular:
        os.close(descriptor)
        raise IngestError("source must be a regular file")
    staging: Path | None = None
    try:
        with os.fdopen(descriptor, "rb") as stream:
            output_fd, name = tempfile.mkstemp(prefix="signaltrail-source-")
            staging = Path(name)
            digest = hashlib.sha256()
            size = 0
            with os.fdopen(output_fd, "wb") as output:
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
        if staging is not None:
            staging.unlink(missing_ok=True)
        raise

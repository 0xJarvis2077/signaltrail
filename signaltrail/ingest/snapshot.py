"""Copy source bytes once to a bounded private temporary snapshot."""

import hashlib
import os
import re
import tempfile
from pathlib import Path

from signaltrail.ingest.contracts import ParseLimits, SourceSnapshot
from signaltrail.ingest.errors import IngestError, InputLimitError
from signaltrail.safeio import SafeInputError, open_regular_input

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def open_source(
    path: str | Path, limits: ParseLimits, *, expected_sha256: str | None = None
) -> SourceSnapshot:
    """Snapshot a regular file; the digest identifies the bytes actually copied.

    If supplied, the expected digest must match the private snapshot before it
    is returned. A digest obtained independently can pin the upstream version;
    a digest by itself does not authenticate its origin.
    """
    if expected_sha256 is not None and (
        not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256)
    ):
        raise IngestError(
            "expected SHA-256 must be 64 lowercase hexadecimal characters"
        )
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
            actual_sha256 = digest.hexdigest()
            if expected_sha256 is not None and actual_sha256 != expected_sha256:
                raise IngestError("source SHA-256 does not match expected value")
            return SourceSnapshot(staging, actual_sha256, size)
    except BaseException:
        if staging_name is not None:
            try:
                os.unlink(staging_name)
            except FileNotFoundError:
                pass
        raise

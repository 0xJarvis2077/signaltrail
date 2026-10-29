"""Check a supplied source file against a raw artifact's recorded claim."""

import re
from pathlib import Path
from typing import Any

from signaltrail.ingest.contracts import ParseLimits
from signaltrail.ingest.errors import IngestError
from signaltrail.ingest.snapshot import open_source
from signaltrail.storage import Storage

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def verify_source(store: Storage, artifact_id: str, path: str | Path) -> dict[str, Any]:
    """Compare one private source snapshot to an intact raw artifact's claim.

    The artifact and its metadata are checked in a single database snapshot.
    The source is copied and hashed under the default ingestion limits. Matching
    bytes do not establish publisher identity or prove that the stored records
    were parsed from the claimed source file.
    """
    limits = ParseLimits()
    with store.read_snapshot():
        artifact = store.verify(artifact_id, "raw")
        digest = artifact.metadata.get("source_sha256")
        size = artifact.metadata.get("source_size")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise IngestError("raw artifact has an invalid source SHA-256")
        if type(size) is not int or not 0 <= size <= 2**63 - 1:
            raise IngestError("raw artifact has an invalid source size")
        if size > limits.max_source_bytes:
            raise IngestError("source exceeds max_source_bytes")
        with open_source(path, limits, expected_sha256=digest) as snapshot:
            if snapshot.size != size:
                raise IngestError("source size does not match artifact")
            return {
                "artifact_id": artifact.id,
                "matched": True,
                "sha256": snapshot.sha256,
                "bytes": snapshot.size,
            }

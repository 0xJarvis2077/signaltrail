"""Open the verified contents of an independent bundle in a private snapshot."""

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from signaltrail.delivery.bundle import DeliveryError
from signaltrail.delivery.report import parse_report
from signaltrail.delivery.verify import (
    _INPUT_ERRORS,
    _check_expected,
    _snapshot,
    _verify_snapshot,
)


@dataclass(frozen=True)
class VerifiedBundle:
    """A verified private catalog and report; catalog exists only in the context.

    The catalog file is read-only and should be opened using a SQLite read-only
    URI. Its owner can still change permissions or replace files in its parent
    directory, so callers must not modify it. A fresh report object is returned
    on each access and cannot alter the stored, verified report bytes.
    """

    sha256: str
    size: int
    root_artifact: str
    catalog: Path
    _report_bytes: bytes = field(repr=False)

    @property
    def report(self) -> dict[str, Any]:
        return parse_report(self._report_bytes)


@contextmanager
def open_verified_bundle(
    path: Path, expected_sha256: str | None = None
) -> Iterator[VerifiedBundle]:
    """Verify a private copy, then expose its report and catalog until exit.

    Only one source descriptor is opened. The digest, report, and catalog all
    come from that same bounded private copy and are fully checked, including
    semantic replay, before the context is entered. The supplied digest, when
    present, pins the entire bundle. It does not authenticate its publisher.
    """
    _check_expected(expected_sha256)
    try:
        temporary = tempfile.TemporaryDirectory(prefix="signaltrail-verified-")
    except _INPUT_ERRORS as exc:
        raise DeliveryError("delivery bundle verification failed") from exc
    with temporary as directory:
        root = Path(directory)
        snapshot = root / "snapshot.zip"
        try:
            digest, size = _snapshot(Path(path), snapshot)
            result = _verify_snapshot(
                root, snapshot, digest, size, expected_sha256, include_report=True
            )
            catalog = root / "catalog.sqlite3"
            catalog.chmod(0o400)
        except DeliveryError:
            raise
        except _INPUT_ERRORS as exc:
            raise DeliveryError("delivery bundle verification failed") from exc
        yield VerifiedBundle(
            sha256=digest,
            size=size,
            root_artifact=result["root_artifact"],
            catalog=catalog,
            _report_bytes=result["_report_bytes"],
        )

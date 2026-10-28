"""Create deterministic, standalone delivery bundles without overwriting files."""

import ctypes
import errno
import hashlib
import os
import sqlite3
import sys
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any, BinaryIO

from signaltrail.delivery.report import make_report
from signaltrail.storage import Artifact, Storage
from signaltrail.storage.encoding import json_bytes

MAX_CATALOG_BYTES = 128 * 1024 * 1024
MAX_REPORT_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 4096
MAX_BUNDLE_BYTES = 130 * 1024 * 1024
_KINDS = ("raw", "normalized", "validated", "correlated", "alerted")
_NAMES = ("catalog.sqlite3", "report.json", "manifest.json")
_DIRFD_SUPPORTED = (
    all(call in os.supports_dir_fd for call in (os.open, os.stat))
    and os.stat in os.supports_follow_symlinks
)


class DeliveryError(ValueError):
    """Delivery data or safe output publication could not be completed."""


class _LimitedWriter:
    """Keep ZIP writes below the hard limit, including rewritten headers."""

    def __init__(self, stream: BinaryIO, maximum: int):
        self.stream = stream
        self.maximum = maximum

    def write(self, data: bytes) -> int:
        if self.stream.tell() + len(data) > self.maximum:
            raise DeliveryError("bundle exceeds byte limit")
        return self.stream.write(data)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.stream, name)


def _lineage(store: Storage, root: str) -> list[Artifact]:
    """Require exactly the five intended artifact kinds and no earlier parent."""
    chain: list[Artifact] = []
    current: str | None = root
    for kind in reversed(_KINDS):
        if current is None:
            raise DeliveryError("artifact lineage is incomplete")
        artifact = store.verify(current, kind)
        chain.append(artifact)
        current = artifact.parent_id
    if current is not None:
        raise DeliveryError("raw artifact must be the lineage root")
    return list(reversed(chain))


def _copy_lineage(
    store: Storage, scratch: Storage, chain: list[Artifact], path: Path
) -> None:
    """Copy only the requested lineage, preserving identity at every level."""
    previous: str | None = None
    for artifact in chain:
        source = store.iterate(artifact.id, artifact.kind)
        try:
            if artifact.kind == "raw":
                copied = scratch.store_raw(source, artifact.metadata)
            else:
                if previous is None:
                    raise DeliveryError("artifact lineage is incomplete")
                copied = scratch.store(
                    artifact.kind, previous, artifact.metadata, source
                )
        finally:
            close = getattr(source, "close", None)
            if callable(close):
                close()
        if copied != artifact.id:
            raise DeliveryError("artifact identity changed during export")
        scratch.verify(copied, artifact.kind)
        previous = copied
        if path.stat().st_size > MAX_CATALOG_BYTES:
            raise DeliveryError("catalog exceeds byte limit")


def _standalone_catalog(path: Path) -> None:
    """Ensure the database has no uncheckpointed WAL and is independently openable."""
    try:
        with closing(sqlite3.connect(path, isolation_level=None)) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            if mode.lower() == "wal":
                busy, _pages, _checkpointed = conn.execute(
                    "PRAGMA wal_checkpoint(TRUNCATE)"
                ).fetchone()
                if busy:
                    raise DeliveryError("catalog WAL checkpoint is busy")
            mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if mode.lower() != "delete":
                raise DeliveryError("catalog cannot use standalone journal mode")
            if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise DeliveryError("export catalog failed integrity check")
    except sqlite3.Error as exc:
        raise DeliveryError("cannot finalize export catalog") from exc


def _hash_file(path: Path, maximum: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            size += len(block)
            if size > maximum:
                raise DeliveryError("catalog exceeds byte limit")
            digest.update(block)
    return digest.hexdigest(), size


def _zip_info(name: str, size: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = 0o100600 << 16
    info.file_size = size
    info.extra = b""
    info.comment = b""
    return info


def _write_zip(stream: BinaryIO, catalog: Path, report: bytes, manifest: bytes) -> None:
    with zipfile.ZipFile(
        _LimitedWriter(stream, MAX_BUNDLE_BYTES), "w", allowZip64=False
    ) as archive:
        for name, size, source in (
            (_NAMES[0], catalog.stat().st_size, catalog),
            (_NAMES[1], len(report), report),
            (_NAMES[2], len(manifest), manifest),
        ):
            with archive.open(_zip_info(name, size), "w") as output:
                if isinstance(source, Path):
                    with source.open("rb") as input_file:
                        while block := input_file.read(1024 * 1024):
                            output.write(block)
                else:
                    output.write(source)


def _open_target_directory(destination: Path) -> int:
    """Anchor all output operations to one directory rather than a mutable path."""
    if not destination.name or destination.name in {".", ".."}:
        raise DeliveryError("destination must name a file")
    if not _DIRFD_SUPPORTED:
        raise DeliveryError("safe directory-relative publication is unavailable")
    try:
        return os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as exc:
        raise DeliveryError("cannot open destination directory") from exc


def _anonymous_staging(directory_fd: int, private_directory: Path) -> BinaryIO:
    """Create a seekable unnamed file on the output filesystem.

    Linux O_TMPFILE has no pathname at any time. On macOS TemporaryFile creates
    and immediately unlinks a file inside the already-private scratch directory;
    no temporary filename is ever placed in the potentially shared output folder.
    """
    if sys.platform.startswith("linux"):
        tmpfile = getattr(os, "O_TMPFILE", None)
        if tmpfile is None:
            raise DeliveryError("safe anonymous staging is unavailable")
        try:
            descriptor = os.open(".", os.O_RDWR | tmpfile, 0o600, dir_fd=directory_fd)
        except OSError as exc:
            raise DeliveryError("safe anonymous staging is unavailable") from exc
        try:
            return os.fdopen(descriptor, "w+b")
        except BaseException:
            os.close(descriptor)
            raise
    if sys.platform == "darwin":
        try:
            # The caller owns the returned stream and closes it with ``with``.
            stream = tempfile.TemporaryFile(mode="w+b", dir=private_directory)  # noqa: SIM115
        except OSError as exc:
            raise DeliveryError("cannot create private anonymous staging") from exc
        try:
            same_filesystem = (
                os.fstat(stream.fileno()).st_dev == os.fstat(directory_fd).st_dev
            )
        except BaseException:
            stream.close()
            raise
        if not same_filesystem:
            stream.close()
            raise DeliveryError(
                "private staging and destination must be on the same filesystem"
            )
        return stream
    raise DeliveryError("safe anonymous staging is unavailable on this platform")


def _publish_fd(source_fd: int, directory_fd: int, name: str) -> None:
    """Atomically publish from the verified open descriptor, never a mutable name."""
    if sys.platform == "darwin":
        library = ctypes.CDLL(None, use_errno=True)
        clone = getattr(library, "fclonefileat", None)
        if clone is None:
            raise DeliveryError("safe descriptor publication is unavailable")
        clone.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        clone.restype = ctypes.c_int
        if clone(source_fd, directory_fd, os.fsencode(name), 0) != 0:
            code = ctypes.get_errno()
            if code == errno.EEXIST:
                raise DeliveryError("destination already exists")
            raise DeliveryError("cannot publish bundle from verified descriptor")
        return
    if sys.platform.startswith("linux"):
        if (
            os.link not in os.supports_follow_symlinks
            or os.link not in os.supports_dir_fd
        ):
            raise DeliveryError("safe descriptor publication is unavailable")
        try:
            # O_TMPFILE without O_EXCL can be linked through procfs with
            # AT_SYMLINK_FOLLOW; no CAP_DAC_READ_SEARCH privilege is required.
            os.link(
                f"/proc/self/fd/{source_fd}",
                name,
                dst_dir_fd=directory_fd,
                follow_symlinks=True,
            )
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                raise DeliveryError("destination already exists") from exc
            raise DeliveryError(
                "cannot publish bundle from verified descriptor"
            ) from exc
        return
    raise DeliveryError("safe descriptor publication is unavailable on this platform")


def _same_directory(path: Path, directory_fd: int) -> bool:
    """Detect a renamed or replaced output directory before/after publishing."""
    try:
        visible = path.stat()
        opened = os.fstat(directory_fd)
    except OSError:
        return False
    return (visible.st_dev, visible.st_ino) == (opened.st_dev, opened.st_ino)


def _publish(
    catalog: Path, report: bytes, manifest: bytes, destination: Path, root: str
) -> dict[str, Any]:
    directory_fd = _open_target_directory(destination)
    try:
        # The descriptor publication still enforces no-overwrite atomically if
        # a destination appears after this advisory early check.
        try:
            os.stat(destination.name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise DeliveryError("destination already exists")
        with _anonymous_staging(directory_fd, catalog.parent) as stream:
            _write_zip(stream, catalog, report, manifest)
            stream.flush()
            os.fsync(stream.fileno())
            size = stream.seek(0, os.SEEK_END)
            if size > MAX_BUNDLE_BYTES:
                raise DeliveryError("bundle exceeds byte limit")
            stream.seek(0)
            digest = hashlib.sha256()
            while block := stream.read(1024 * 1024):
                digest.update(block)
            digest_hex = digest.hexdigest()
            # Import lazily: the independent verifier shares our public size
            # constants. It copies directly from this open descriptor and applies
            # its own fixed resource budgets plus complete semantic replay.
            from signaltrail.delivery.verify import verify_stream

            verified = verify_stream(stream, expected_sha256=digest_hex)
            if (
                verified.get("verified") is not True
                or verified.get("root_artifact") != root
                or verified.get("bytes") != size
            ):
                raise DeliveryError("staged bundle verification disagrees with export")
            if not _same_directory(destination.parent, directory_fd):
                raise DeliveryError("destination directory changed during publication")
            _publish_fd(stream.fileno(), directory_fd, destination.name)
            if not _same_directory(destination.parent, directory_fd):
                # It is unsafe to unlink this name: a competing process could
                # have replaced it after publication. Report the ambiguity.
                raise DeliveryError(
                    "destination directory changed during publication; "
                    "a bundle may remain in the original directory"
                )
        return {"sha256": digest_hex, "bytes": size}
    finally:
        os.close(directory_fd)


def export_bundle(store: Storage, alerted_id: str, destination: Path) -> dict[str, Any]:
    """Export only one verified event lineage to a deterministic standalone ZIP.

    Report generation validates the full semantic chain in one source snapshot.
    The output contains private raw events and configurations and must be handled
    accordingly. Atomic publication requires descriptor-based file cloning on
    macOS or anonymous files and procfs on Linux; unsupported filesystems fail.
    """
    destination = Path(destination)
    with tempfile.TemporaryDirectory(prefix="signaltrail-bundle-") as directory:
        catalog = Path(directory) / "catalog.sqlite3"
        with store.read_snapshot():
            # make_report includes a full alert_report semantic replay.
            report = make_report(store, alerted_id)
            if not isinstance(report, bytes) or len(report) > MAX_REPORT_BYTES:
                raise DeliveryError("report exceeds byte limit or is not bytes")
            chain = _lineage(store, alerted_id)
            with Storage(catalog, limits=store.limits) as scratch:
                _copy_lineage(store, scratch, chain, catalog)
                # Prove that the standalone copy independently reproduces the
                # exact report before anything is published.
                if make_report(scratch, alerted_id) != report:
                    raise DeliveryError("standalone report differs from source report")
        _standalone_catalog(catalog)
        catalog_hash, catalog_size = _hash_file(catalog, MAX_CATALOG_BYTES)
        manifest = json_bytes(
            {
                "version": 1,
                "root_artifact": alerted_id,
                "catalog_sha256": catalog_hash,
                "catalog_size": catalog_size,
                "report_sha256": hashlib.sha256(report).hexdigest(),
                "report_size": len(report),
            }
        )
        if len(manifest) > MAX_MANIFEST_BYTES:
            raise DeliveryError("manifest exceeds byte limit")
        result = _publish(catalog, report, manifest, destination, alerted_id)
    return {"root_artifact": alerted_id, **result}

"""Independently verify a bounded, standalone SignalTrail delivery bundle."""

import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import struct
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any, BinaryIO

from signaltrail.alerts.config import AlertConfigError
from signaltrail.alerts.engine import AlertError
from signaltrail.alerts.service import AlertServiceError
from signaltrail.correlation.config import CorrelationConfigError
from signaltrail.correlation.engine import CorrelationError
from signaltrail.correlation.service import CorrelationServiceError
from signaltrail.delivery.bundle import (
    MAX_BUNDLE_BYTES,
    MAX_CATALOG_BYTES,
    MAX_MANIFEST_BYTES,
    MAX_REPORT_BYTES,
    DeliveryError,
)
from signaltrail.delivery.report import DeliveryReportError, make_report, parse_report
from signaltrail.normalize.config import ConfigError
from signaltrail.normalize.service import NormalizeError
from signaltrail.quality.config import QualityConfigError
from signaltrail.quality.rules import QualityError
from signaltrail.quality.service import QualityServiceError
from signaltrail.storage import Storage, StorageError
from signaltrail.storage.schema import _SCHEMA, SCHEMA_VERSION

_NAMES = ("catalog.sqlite3", "report.json", "manifest.json")
_LIMITS = dict(zip(_NAMES, (MAX_CATALOG_BYTES, MAX_REPORT_BYTES, MAX_MANIFEST_BYTES)))
_ID = re.compile(r"[0-9a-f]{64}\Z")
_MANIFEST_KEYS = frozenset(
    {
        "version",
        "root_artifact",
        "catalog_sha256",
        "catalog_size",
        "report_sha256",
        "report_size",
    }
)
_CENTRAL_BYTES = sum(46 + len(name.encode("ascii")) for name in _NAMES)
_MAX_ROWS_PER_ARTIFACT = 100_000
_MAX_ROWS = 5 * _MAX_ROWS_PER_ARTIFACT
_SQL_STEPS = 200_000_000
_EXPECTED_SCHEMA = dict(
    zip(
        (("table", "artifacts"), ("table", "records"), ("index", "artifact_parent")),
        (
            " ".join(statement.split())
            for statement in _SCHEMA.split(";")
            if statement.strip()
        ),
        strict=True,
    )
)
_INPUT_ERRORS = (
    OSError,
    sqlite3.Error,
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    struct.error,
    UnicodeError,
    StorageError,
    DeliveryReportError,
    AlertConfigError,
    AlertError,
    AlertServiceError,
    CorrelationConfigError,
    CorrelationError,
    CorrelationServiceError,
    ConfigError,
    NormalizeError,
    QualityConfigError,
    QualityError,
    QualityServiceError,
)


def _snapshot(path: Path, target: Path) -> tuple[str, int]:
    """Copy and hash the bytes actually read into a private temporary directory."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise DeliveryError("bundle must be a regular file")
        source = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with source:
        return _copy_stream(source, target)


def _copy_stream(source: BinaryIO, target: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with target.open("xb") as output:
        while True:
            try:
                block = source.read(min(1024 * 1024, MAX_BUNDLE_BYTES - size + 1))
            except ValueError as exc:
                raise DeliveryError("cannot read bundle stream") from exc
            if not isinstance(block, bytes):
                raise DeliveryError("bundle stream must return bytes")
            if not block:
                break
            size += len(block)
            if size > MAX_BUNDLE_BYTES:
                raise DeliveryError("bundle exceeds byte limit")
            digest.update(block)
            output.write(block)
    return digest.hexdigest(), size


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    value = stream.read(size)
    if len(value) != size:
        raise DeliveryError("truncated ZIP structure")
    return value


def _zip_layout(path: Path, size: int) -> dict[str, zipfile.ZipInfo]:
    """Require one contiguous ZIP without prefixes, trailers or hidden records."""
    if size < 22:
        raise DeliveryError("truncated ZIP end record")
    with path.open("rb") as stream:
        stream.seek(-22, os.SEEK_END)
        (
            signature,
            disk,
            central_disk,
            disk_entries,
            entries,
            central_size,
            central_offset,
            comment,
        ) = struct.unpack("<4s4H2IH", _read_exact(stream, 22))
        if (
            signature != b"PK\x05\x06"
            or disk != 0
            or central_disk != 0
            or disk_entries != len(_NAMES)
            or entries != len(_NAMES)
            or comment != 0
            or central_size != _CENTRAL_BYTES
            or central_offset + central_size != size - 22
        ):
            raise DeliveryError("invalid ZIP end record or extra bytes")
        with zipfile.ZipFile(stream, "r") as archive:
            infos = archive.infolist()
            if archive.start_dir != central_offset or len(infos) != len(_NAMES):
                raise DeliveryError("invalid ZIP central directory")
            if len({info.filename for info in infos}) != len(_NAMES):
                raise DeliveryError("duplicate ZIP member")
            if {info.filename for info in infos} != set(_NAMES):
                raise DeliveryError("unexpected ZIP member")
            position = 0
            for info in sorted(infos, key=lambda item: item.header_offset):
                mode = info.external_attr >> 16
                file_type = stat.S_IFMT(mode)
                if (
                    info.header_offset != position
                    or info.is_dir()
                    or file_type not in (0, stat.S_IFREG)
                    or info.external_attr & 0x10
                    or info.flag_bits & ~0x800
                    or info.compress_type != zipfile.ZIP_STORED
                    or info.compress_size != info.file_size
                    or info.file_size > _LIMITS[info.filename]
                    or info.extra
                    or info.comment
                ):
                    raise DeliveryError("unsupported or unsafe ZIP member")
                stream.seek(position)
                (
                    local_signature,
                    _version,
                    flags,
                    method,
                    _time,
                    _date,
                    crc,
                    compressed,
                    uncompressed,
                    name_length,
                    extra_length,
                ) = struct.unpack("<4s5H3I2H", _read_exact(stream, 30))
                name = info.filename.encode("ascii")
                if (
                    local_signature != b"PK\x03\x04"
                    or flags != info.flag_bits
                    or method != info.compress_type
                    or crc != info.CRC
                    or compressed != info.compress_size
                    or uncompressed != info.file_size
                    or name_length != len(name)
                    or extra_length != 0
                    or _read_exact(stream, name_length) != name
                ):
                    raise DeliveryError("ZIP local and central records disagree")
                position += 30 + name_length + compressed
                if position > central_offset:
                    raise DeliveryError("ZIP members overlap central directory")
            if position != central_offset:
                raise DeliveryError("ZIP contains hidden or extra data")
            return {info.filename: info for info in infos}


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DeliveryError("manifest contains duplicate keys")
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise DeliveryError("manifest contains a non-finite number")


def _manifest(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise DeliveryError("manifest is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict) or set(value) != _MANIFEST_KEYS:
        raise DeliveryError("manifest has invalid fields")
    if type(value["version"]) is not int or value["version"] != 1:
        raise DeliveryError("unsupported manifest version")
    for field in ("root_artifact", "catalog_sha256", "report_sha256"):
        if not isinstance(value[field], str) or not _ID.fullmatch(value[field]):
            raise DeliveryError("manifest has invalid identifier or hash")
    for field, maximum in (
        ("catalog_size", MAX_CATALOG_BYTES),
        ("report_size", MAX_REPORT_BYTES),
    ):
        if type(value[field]) is not int or not 0 < value[field] <= maximum:
            raise DeliveryError("manifest has invalid member size")
    return value


def _read_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, target: BinaryIO
) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    limit = _LIMITS[info.filename]
    with archive.open(info, "r") as member:
        while block := member.read(min(1024 * 1024, limit - size + 1)):
            size += len(block)
            if size > limit:
                raise DeliveryError("bundle member exceeds byte limit")
            digest.update(block)
            target.write(block)
    if size != info.file_size:
        raise DeliveryError("bundle member size disagrees with directory")
    return digest.hexdigest(), size


def _limit_sql(connection: sqlite3.Connection) -> None:
    """Bound SQLite individual values and virtual-machine work on untrusted input."""
    connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * 1024 * 1024)
    connection.execute("PRAGMA trusted_schema=OFF")
    calls = 0

    def stop() -> int:
        nonlocal calls
        calls += 1000
        return int(calls > _SQL_STEPS)

    connection.set_progress_handler(stop, 1000)


def _preflight_catalog(path: Path) -> None:
    """Check SQLite structure and simple workload limits before semantic replay."""
    uri = path.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.execute("PRAGMA query_only=ON")
        _limit_sql(connection)
        if connection.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
            raise DeliveryError("catalog is not a standalone SQLite snapshot")
        if connection.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise DeliveryError("unsupported catalog schema version")
        if connection.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
            raise DeliveryError("catalog integrity check failed")
        objects = list(
            connection.execute(
                "SELECT type, name, sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'"
            )
        )
        if len(objects) != len(_EXPECTED_SCHEMA) or any(
            not isinstance(sql, str)
            or _EXPECTED_SCHEMA.get((kind, name)) != " ".join(sql.split())
            for kind, name, sql in objects
        ):
            raise DeliveryError("catalog has unexpected schema objects")
        # Exact CREATE statements preserve CHECK/UNIQUE/PK constraints. Also
        # inspect parsed foreign keys and independently search for orphan rows:
        # foreign_key_check alone returns no violations when an attacker has
        # rebuilt a same-named table without declaring its foreign key.
        if connection.execute("PRAGMA foreign_key_list(artifacts)").fetchall() != [
            (0, 0, "artifacts", "parent_id", "id", "NO ACTION", "NO ACTION", "NONE")
        ] or connection.execute("PRAGMA foreign_key_list(records)").fetchall() != [
            (0, 0, "artifacts", "artifact_id", "id", "NO ACTION", "NO ACTION", "NONE")
        ]:
            raise DeliveryError("catalog has unexpected foreign keys")
        artifacts = connection.execute(
            "SELECT record_count, byte_count, length(CAST(metadata AS BLOB)) FROM artifacts LIMIT 6"
        ).fetchall()
        if len(artifacts) != 5:
            raise DeliveryError("catalog must contain exactly one five-stage lineage")
        for count, size, metadata_size in artifacts:
            if (
                type(count) is not int
                or not 0 <= count <= _MAX_ROWS_PER_ARTIFACT
                or type(size) is not int
                or not 0 <= size <= 100 * 1024 * 1024
                or type(metadata_size) is not int
                or metadata_size > 65_536
            ):
                raise DeliveryError("catalog artifact exceeds resource limit")
        count = connection.execute(
            "SELECT COUNT(*) FROM (SELECT 1 FROM records LIMIT ?)", (_MAX_ROWS + 1,)
        ).fetchone()[0]
        if count > _MAX_ROWS:
            raise DeliveryError("catalog record count exceeds resource limit")
        if connection.execute(
            "SELECT 1 FROM records WHERE length(CAST(value AS BLOB)) > ? LIMIT 1",
            (1024 * 1024,),
        ).fetchone():
            raise DeliveryError("catalog record exceeds resource limit")
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise DeliveryError("catalog has invalid references")
        if (
            connection.execute(
                "SELECT 1 FROM records AS r LEFT JOIN artifacts AS a ON a.id=r.artifact_id "
                "WHERE a.id IS NULL LIMIT 1"
            ).fetchone()
            or connection.execute(
                "SELECT 1 FROM artifacts AS c LEFT JOIN artifacts AS p ON p.id=c.parent_id "
                "WHERE c.parent_id IS NOT NULL AND p.id IS NULL LIMIT 1"
            ).fetchone()
        ):
            raise DeliveryError("catalog has invalid references")


def _check_expected(expected_sha256: str | None) -> None:
    if expected_sha256 is not None and (
        not isinstance(expected_sha256, str) or not _ID.fullmatch(expected_sha256)
    ):
        raise DeliveryError("expected SHA-256 must be lowercase hexadecimal")


def _verify_snapshot(
    root: Path, snapshot: Path, digest: str, size: int, expected_sha256: str | None,
    *, include_report: bool = False,
) -> dict[str, Any]:
    if expected_sha256 is not None and digest != expected_sha256:
        raise DeliveryError("bundle SHA-256 does not match expected value")
    infos = _zip_layout(snapshot, size)
    with zipfile.ZipFile(snapshot, "r") as archive:
        manifest_file = io.BytesIO()
        _read_member(archive, infos["manifest.json"], manifest_file)
        manifest = _manifest(manifest_file.getvalue())
        catalog = root / "catalog.sqlite3"
        with catalog.open("xb") as output:
            catalog_hash, catalog_size = _read_member(
                archive, infos["catalog.sqlite3"], output
            )
        report_file = io.BytesIO()
        report_hash, report_size = _read_member(
            archive, infos["report.json"], report_file
        )
        if (
            catalog_hash != manifest["catalog_sha256"]
            or catalog_size != manifest["catalog_size"]
            or report_hash != manifest["report_sha256"]
            or report_size != manifest["report_size"]
        ):
            raise DeliveryError("bundle member digest or size mismatch")
        report = report_file.getvalue()
    parsed = parse_report(report)
    if parsed["root_artifact"] != manifest["root_artifact"]:
        raise DeliveryError("report and manifest roots disagree")
    _preflight_catalog(catalog)
    with Storage(catalog) as store:
        _limit_sql(store._connection)
        store.verify(manifest["root_artifact"], "alerted")
        if make_report(store, manifest["root_artifact"]) != report:
            raise DeliveryError("delivery report does not match semantic replay")
    result = {
        "verified": True,
        "root_artifact": manifest["root_artifact"],
        "sha256": digest,
        "bytes": size,
    }
    if include_report:
        result["_report_bytes"] = report
    return result


def verify_bundle(path: Path, expected_sha256: str | None = None) -> dict[str, Any]:
    """Verify one private snapshot and reproduce its complete report offline.

    ZIP_STORED is the only supported compression mode. Optional independently
    obtained SHA-256 pins the whole archive; otherwise hashes prove internal
    consistency only. Replays may use temporary storage but never the source
    workspace. No archive member is extracted using its embedded path.
    """
    _check_expected(expected_sha256)
    try:
        with tempfile.TemporaryDirectory(prefix="signaltrail-verify-") as directory:
            root = Path(directory)
            snapshot = root / "snapshot.zip"
            digest, size = _snapshot(Path(path), snapshot)
            return _verify_snapshot(root, snapshot, digest, size, expected_sha256)
    except DeliveryError:
        raise
    except _INPUT_ERRORS as exc:
        raise DeliveryError("delivery bundle verification failed") from exc


def verify_stream(
    stream: BinaryIO, expected_sha256: str | None = None
) -> dict[str, Any]:
    """Verify a seekable binary stream without closing or moving it permanently.

    The complete stream is copied into a private snapshot; its original offset
    is restored even if copying fails. The verified snapshot does not prevent a
    separate writer from modifying the original stream after verification.
    """
    _check_expected(expected_sha256)
    try:
        with tempfile.TemporaryDirectory(prefix="signaltrail-verify-") as directory:
            root = Path(directory)
            snapshot = root / "snapshot.zip"
            try:
                position = stream.tell()
            except (OSError, ValueError) as exc:
                raise DeliveryError("bundle stream must be open and seekable") from exc
            try:
                try:
                    stream.seek(0)
                except (OSError, ValueError) as exc:
                    raise DeliveryError(
                        "bundle stream must be open and seekable"
                    ) from exc
                digest, size = _copy_stream(stream, snapshot)
            finally:
                try:
                    stream.seek(position)
                except (OSError, ValueError) as exc:
                    raise DeliveryError(
                        "cannot restore bundle stream position"
                    ) from exc
            return _verify_snapshot(root, snapshot, digest, size, expected_sha256)
    except DeliveryError:
        raise
    except _INPUT_ERRORS as exc:
        raise DeliveryError("delivery bundle verification failed") from exc

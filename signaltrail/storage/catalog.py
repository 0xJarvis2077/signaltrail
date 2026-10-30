"""Transactional storage for reproducible, content-addressed artifacts."""

from dataclasses import dataclass
from contextlib import contextmanager
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Iterator

from signaltrail.storage.encoding import hash_row, json_bytes, start_hash
from signaltrail.storage.errors import ArtifactCorrupt, ArtifactNotFound, InvalidArtifact, StorageError
from signaltrail.storage.schema import initialize, require_initialized

_ID = re.compile(r"[0-9a-f]{64}\Z")
_KIND = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")


def _unique_metadata_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate metadata key")
        result[key] = value
    return result


@dataclass(frozen=True)
class Limits:
    """Upper bounds applied before an artifact is made visible."""

    records: int = 100_000
    row_bytes: int = 1_048_576
    total_bytes: int = 104_857_600
    metadata_bytes: int = 65_536

    def __post_init__(self) -> None:
        if any(type(value) is not int or value <= 0 for value in vars(self).values()):
            raise ValueError("storage limits must be positive integers")


@dataclass(frozen=True)
class Artifact:
    id: str
    kind: str
    parent_id: str | None
    metadata: dict[str, Any]
    record_count: int
    byte_count: int


class Storage:
    """SQLite-backed artifact store; one instance owns one database connection.

    Writes stream through a temporary SQLite table under a single transaction.
    The content-derived ID is published only after the input has been consumed.
    Instances should be closed (or used as context managers) after use.
    With ``create=False``, the path must already be an initialized catalog;
    the resulting connection remains writable.
    For a literal filename such as ``:memory:`` or one beginning with
    ``file:``, pass an absolute path if constructing a :class:`Path` first;
    otherwise its normalization may discard the leading ``./``.
    """

    def __init__(
        self, path: str | Path, limits: Limits | None = None, *, create: bool = True
    ):
        original_path = str(path)
        if not create and original_path == ":memory:":
            raise StorageError("cannot reopen an in-memory workspace")
        self.path = Path(path)
        normalized_path = str(self.path)
        if (
            normalized_path == ":memory:" and original_path != ":memory:"
        ) or (
            normalized_path.startswith("file:") and not original_path.startswith("file:")
        ):
            self.path = self.path.absolute()
        self.limits = limits or Limits()
        if create:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._connection = sqlite3.connect(self.path, isolation_level=None, timeout=30)
        else:
            uri = self.path.absolute().as_uri() + "?mode=rw"
            self._connection = sqlite3.connect(
                uri, uri=True, isolation_level=None, timeout=30
            )
        try:
            self._connection.execute("PRAGMA foreign_keys=ON")
            if create:
                initialize(self._connection)
            else:
                require_initialized(self._connection)
        except BaseException:
            self._connection.close()
            raise

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @contextmanager
    def read_snapshot(self) -> Iterator["Storage"]:
        """Group verification and record consumption in one SQLite snapshot.

        Exhaust record iterators inside this context. Existing transactions,
        including the write transaction used during publication, remain owned
        by their caller and are neither committed nor rolled back here.
        """
        conn = self._connection
        if conn.in_transaction:
            yield self
            return
        conn.execute("BEGIN")
        try:
            yield self
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    def store_raw(
        self, records: Iterable[tuple[int, dict[str, Any]]], metadata: dict[str, Any]
    ) -> str:
        """Publish original events with the digest and length of source bytes."""
        if not isinstance(metadata, dict):
            raise InvalidArtifact("metadata must be an object")
        digest = metadata.get("source_sha256")
        size = metadata.get("source_size")
        if not isinstance(digest, str) or not _ID.fullmatch(digest):
            raise InvalidArtifact("source_sha256 must be a lowercase SHA-256 hex digest")
        if type(size) is not int or not 0 <= size <= 2**63 - 1:
            raise InvalidArtifact("source_size must be a non-negative byte count")
        return self.store("raw", None, metadata, records)

    def store(
        self, kind: str, parent_id: str | None, metadata: dict[str, Any],
        records: Iterable[tuple[int, dict[str, Any]]],
    ) -> str:
        """Store a stage artifact; callers own stage-specific input contracts."""
        if not isinstance(kind, str) or not _KIND.fullmatch(kind):
            raise InvalidArtifact("kind must be a lowercase artifact type")
        if parent_id is not None and (
            not isinstance(parent_id, str) or not _ID.fullmatch(parent_id)
        ):
            raise InvalidArtifact("parent_id must be a lowercase SHA-256 digest")
        if kind == "raw" and parent_id is not None:
            raise InvalidArtifact("raw artifacts cannot have a parent")
        if kind != "raw" and parent_id is None:
            raise InvalidArtifact("derived artifacts require a parent")
        if not isinstance(metadata, dict):
            raise InvalidArtifact("metadata must be an object")
        if kind == "raw":
            digest, source_size = metadata.get("source_sha256"), metadata.get("source_size")
            if not isinstance(digest, str) or not _ID.fullmatch(digest):
                raise InvalidArtifact("source_sha256 must be a lowercase SHA-256 hex digest")
            if type(source_size) is not int or not 0 <= source_size <= 2**63 - 1:
                raise InvalidArtifact("source_size must be a non-negative byte count")
        metadata_bytes = json_bytes(metadata)
        if len(metadata_bytes) > self.limits.metadata_bytes:
            raise InvalidArtifact("metadata exceeds byte limit")
        conn = self._connection
        conn.execute("BEGIN IMMEDIATE")
        try:
            if parent_id is not None:
                # A derived artifact never points to an absent or corrupt input.
                self.verify(parent_id)
            conn.execute("CREATE TEMP TABLE IF NOT EXISTS staged_records "
                         "(position INTEGER PRIMARY KEY, source_line INTEGER, value TEXT)")
            conn.execute("DELETE FROM staged_records")
            hasher = start_hash(kind, parent_id, metadata_bytes)
            count = total = previous_line = 0
            for row in records:
                if not isinstance(row, (tuple, list)) or len(row) != 2:
                    raise InvalidArtifact("each record must contain a source line and object")
                line, value = row
                if type(line) is not int or not previous_line < line <= 2**63 - 1:
                    raise InvalidArtifact("source lines must be positive and strictly increasing")
                if not isinstance(value, dict):
                    raise InvalidArtifact("each record must be an object")
                encoded = json_bytes(value)
                count += 1
                total += len(encoded)
                if count > self.limits.records or len(encoded) > self.limits.row_bytes:
                    raise InvalidArtifact("record exceeds storage limit")
                if total > self.limits.total_bytes:
                    raise InvalidArtifact("artifact exceeds total byte limit")
                hash_row(hasher, line, encoded)
                conn.execute("INSERT INTO staged_records VALUES (?, ?, ?)",
                             (count - 1, line, encoded.decode("utf-8")))
                previous_line = line
            artifact_id = hasher.hexdigest()
            existing = conn.execute("SELECT 1 FROM artifacts WHERE id=?", (artifact_id,)).fetchone()
            if existing:
                self.verify(artifact_id)
            else:
                conn.execute(
                    "INSERT INTO artifacts VALUES (?, ?, ?, ?, ?, ?)",
                    (artifact_id, kind, parent_id, metadata_bytes.decode("utf-8"), count, total),
                )
                conn.execute(
                    "INSERT INTO records SELECT ?, position, source_line, value FROM staged_records",
                    (artifact_id,),
                )
            conn.execute("DELETE FROM staged_records")
            conn.commit()
            return artifact_id
        except BaseException:
            conn.rollback()
            raise

    def get(self, artifact_id: str, expected_kind: str | None = None) -> Artifact:
        """Read artifact metadata. Use verify before consuming untrusted storage."""
        if not isinstance(artifact_id, str) or not _ID.fullmatch(artifact_id):
            raise InvalidArtifact("artifact ID must be a lowercase SHA-256 digest")
        row = self._connection.execute(
            "SELECT id, kind, parent_id, metadata, record_count, byte_count "
            "FROM artifacts WHERE id=?", (artifact_id,),
        ).fetchone()
        if row is None:
            raise ArtifactNotFound(f"artifact not found: {artifact_id}")
        kind, parent_id, record_count, byte_count = row[1], row[2], row[4], row[5]
        if (
            not isinstance(kind, str)
            or (parent_id is not None and not isinstance(parent_id, str))
            or type(record_count) is not int
            or record_count < 0
            or type(byte_count) is not int
            or byte_count < 0
        ):
            raise ArtifactCorrupt("invalid artifact header")
        if expected_kind is not None and row[1] != expected_kind:
            raise InvalidArtifact(f"expected {expected_kind} artifact, got {row[1]}")
        try:
            metadata = json.loads(row[3], object_pairs_hook=_unique_metadata_object)
            if not isinstance(metadata, dict):
                raise ValueError("metadata is not an object")
            json_bytes(metadata)
        except (InvalidArtifact, TypeError, ValueError, RecursionError) as exc:
            raise ArtifactCorrupt("invalid artifact metadata") from exc
        return Artifact(row[0], row[1], row[2], metadata, row[4], row[5])

    def list_artifacts(
        self, limit: int = 100, offset: int = 0, *, kind: str | None = None
    ) -> list[Artifact]:
        """Return an ID-ordered page, optionally filtered by artifact kind."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise InvalidArtifact("limit must be between 1 and 1000")
        if type(offset) is not int or not 0 <= offset <= 2**63 - 1:
            raise InvalidArtifact("offset must be a non-negative integer")
        if kind is not None and (not isinstance(kind, str) or not _KIND.fullmatch(kind)):
            raise InvalidArtifact("kind must be a lowercase artifact type")
        with self.read_snapshot():
            if kind is None:
                ids = self._connection.execute(
                    "SELECT id FROM artifacts ORDER BY id LIMIT ? OFFSET ?", (limit, offset),
                ).fetchall()
            else:
                ids = self._connection.execute(
                    "SELECT id FROM artifacts WHERE kind=? ORDER BY id LIMIT ? OFFSET ?",
                    (kind, limit, offset),
                ).fetchall()
            return [self.get(row[0]) for row in ids]

    def iterate(self, artifact_id: str, expected_kind: str | None = None) -> Iterator[tuple[int, dict[str, Any]]]:
        """Iterate stored records in their original order without materializing them."""
        self.get(artifact_id, expected_kind)
        cursor = self._connection.execute(
            "SELECT source_line, value FROM records WHERE artifact_id=? ORDER BY position",
            (artifact_id,),
        )
        for line, encoded in cursor:
            try:
                value = json.loads(encoded)
                if not isinstance(value, dict):
                    raise ValueError("record is not an object")
                json_bytes(value)
            except (InvalidArtifact, TypeError, ValueError, RecursionError) as exc:
                raise ArtifactCorrupt("invalid stored record") from exc
            yield line, value

    def verify(self, artifact_id: str, expected_kind: str | None = None) -> Artifact:
        """Verify this artifact and all ancestors, rejecting damaged lineage."""
        with self.read_snapshot():
            result = self._verify_one(artifact_id, expected_kind)
            seen = {artifact_id}
            parent_id = result.parent_id
            while parent_id is not None:
                if parent_id in seen or len(seen) >= 1024:
                    raise ArtifactCorrupt("artifact lineage contains a cycle or is too deep")
                seen.add(parent_id)
                try:
                    parent = self._verify_one(parent_id, None)
                except ArtifactNotFound as exc:
                    raise ArtifactCorrupt("artifact lineage has a missing parent") from exc
                parent_id = parent.parent_id
            return result

    def _verify_one(self, artifact_id: str, expected_kind: str | None) -> Artifact:
        """Check one identity and its immediate parent reference."""
        artifact = self.get(artifact_id, expected_kind)
        try:
            encoded_metadata = json_bytes(artifact.metadata)
            hasher = start_hash(artifact.kind, artifact.parent_id, encoded_metadata)
            rows = self._connection.execute(
                "SELECT position, source_line, value FROM records "
                "WHERE artifact_id=? ORDER BY position", (artifact_id,),
            )
            count = size = previous_line = 0
            for position, line, value in rows:
                parsed = json.loads(value)
                if not isinstance(parsed, dict) or type(line) is not int or line <= previous_line:
                    raise ValueError("invalid record")
                encoded = json_bytes(parsed)
                if position != count or encoded.decode("utf-8") != value:
                    raise ValueError("invalid order or noncanonical record")
                count += 1
                size += len(encoded)
                hash_row(hasher, line, encoded)
                previous_line = line
            if artifact.parent_id is not None:
                parent = self._connection.execute(
                    "SELECT 1 FROM artifacts WHERE id=?", (artifact.parent_id,),
                ).fetchone()
                if not parent:
                    raise ValueError("missing parent")
            if (count != artifact.record_count or size != artifact.byte_count
                    or hasher.hexdigest() != artifact.id):
                raise ValueError("identity or counts do not match")
        except (InvalidArtifact, ValueError, TypeError, UnicodeError, RecursionError) as exc:
            raise ArtifactCorrupt(f"artifact integrity check failed: {artifact_id}") from exc
        return artifact

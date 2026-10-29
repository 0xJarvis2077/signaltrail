"""The versioned SQLite representation of immutable artifacts."""

import sqlite3

from signaltrail.storage.errors import StorageError

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE artifacts (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    parent_id TEXT REFERENCES artifacts(id),
    metadata TEXT NOT NULL,
    record_count INTEGER NOT NULL CHECK (record_count >= 0),
    byte_count INTEGER NOT NULL CHECK (byte_count >= 0)
);
CREATE TABLE records (
    artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    position INTEGER NOT NULL CHECK (position >= 0),
    source_line INTEGER NOT NULL CHECK (source_line > 0),
    value TEXT NOT NULL,
    PRIMARY KEY (artifact_id, position),
    UNIQUE (artifact_id, source_line)
);
CREATE INDEX artifact_parent ON artifacts(parent_id);
"""


def require_initialized(connection: sqlite3.Connection) -> None:
    """Require an existing supported catalog without initializing it."""
    # Match initialization's write-lock ordering so a concurrent creator
    # finishes committing the schema before we inspect its version.
    connection.execute("BEGIN IMMEDIATE")
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            raise StorageError("database is not initialized")
        if version != SCHEMA_VERSION:
            raise StorageError(f"unsupported storage schema version: {version}")
        connection.commit()
    except BaseException:
        connection.rollback()
        raise


def initialize(connection: sqlite3.Connection) -> None:
    """Initialize an empty database, or require our existing schema version."""
    # Take the write lock before checking the version so concurrent first opens
    # cannot both conclude that the database needs initialization.
    connection.execute("BEGIN IMMEDIATE")
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA_VERSION):
            raise StorageError(f"unsupported storage schema version: {version}")
        if version == 0:
            existing = connection.execute(
                "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1"
            ).fetchone()
            if existing:
                raise StorageError("refusing to initialize a non-empty SQLite database")
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    connection.execute(statement)
            connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        connection.commit()
    except Exception:
        connection.rollback()
        raise

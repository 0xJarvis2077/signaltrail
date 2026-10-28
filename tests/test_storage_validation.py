"""Invalid input and interrupted imports leave no partial artifacts."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.storage import InvalidArtifact, Limits, Storage, StorageError

META = {"source_sha256": "b" * 64, "source_size": 5}


class StorageValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "store.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)

    def artifact_count(self):
        with closing(sqlite3.connect(self.path)) as connection, connection:
            return connection.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]

    def test_bad_source_metadata_is_rejected(self):
        for metadata in ({}, {**META, "source_sha256": "A" * 64},
                         {**META, "source_size": -1}, {**META, "source_size": True}):
            with self.subTest(metadata=metadata), self.assertRaises(InvalidArtifact):
                self.store.store_raw([], metadata)
        self.assertEqual(self.artifact_count(), 0)

    def test_bad_records_roll_back(self):
        bad_records = [
            [(1, {}), (1, {})], [(0, {})], [(True, {})], [(1, "not an object")],
            [(1, {"v": float("nan")})], [(1, {1: "not string"})],
            [(1, {"nested": (1, 2)})],
        ]
        for records in bad_records:
            with self.subTest(records=records), self.assertRaises(InvalidArtifact):
                self.store.store_raw(records, META)
        self.assertEqual(self.artifact_count(), 0)

    def test_generator_failure_rolls_back_and_allows_retry(self):
        def broken():
            yield 1, {"message": "first"}
            raise RuntimeError("interrupted")
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            self.store.store_raw(broken(), META)
        self.assertEqual(self.artifact_count(), 0)
        identity = self.store.store_raw([(1, {"message": "first"})], META)
        self.assertEqual(self.store.verify(identity).record_count, 1)

    def test_limits_are_checked_before_publish(self):
        with Storage(self.path, Limits(records=1, row_bytes=20, total_bytes=20, metadata_bytes=200)) as limited:
            for records in ([(1, {}), (2, {})], [(1, {"long": "x" * 30})]):
                with self.subTest(records=records), self.assertRaises(InvalidArtifact):
                    limited.store_raw(records, META)
        self.assertEqual(self.artifact_count(), 0)

    def test_invalid_kinds_and_parent_are_rejected(self):
        for kind, parent in (("Invalid", None), ("normalized", None), ("raw", "a" * 64)):
            with self.subTest(kind=kind), self.assertRaises(InvalidArtifact):
                self.store.store(kind, parent, META, [])

    def test_refuses_unrelated_database(self):
        path = Path(self.tmp.name) / "other.sqlite"
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("CREATE TABLE other (value TEXT)")
        with self.assertRaises(StorageError):
            Storage(path)
        with closing(sqlite3.connect(path)) as connection, connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 0)

    def test_connection_is_closed_if_initialization_is_interrupted(self):
        real_connect = sqlite3.connect
        opened = []

        def capture(*args, **kwargs):
            connection = real_connect(*args, **kwargs)
            opened.append(connection)
            return connection

        with (
            patch("signaltrail.storage.catalog.sqlite3.connect", side_effect=capture),
            patch("signaltrail.storage.catalog.initialize", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            Storage(Path(self.tmp.name) / "interrupted.sqlite")
        self.assertEqual(len(opened), 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            opened[0].execute("SELECT 1")

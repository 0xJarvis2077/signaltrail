"""Opening existing catalogs never implicitly creates or initializes them."""

from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from signaltrail.storage import Storage, StorageError


META = {"source_sha256": "a" * 64, "source_size": 5}


class ExistingWorkspaceStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_missing_file_and_parent_are_not_created(self):
        missing = self.root / "missing.sqlite3"
        nested = self.root / "absent" / "catalog.sqlite3"
        for path in (missing, nested):
            with self.subTest(path=path), self.assertRaises(sqlite3.OperationalError):
                Storage(path, create=False)
            self.assertFalse(path.exists())
        self.assertFalse(nested.parent.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_empty_database_is_rejected_without_initialization(self):
        path = self.root / "empty.sqlite3"
        path.touch()
        with self.assertRaisesRegex(StorageError, "not initialized"):
            Storage(path, create=False)
        self.assertTrue(path.is_file())
        self.assertEqual(path.read_bytes(), b"")
        self.assertEqual([item.name for item in self.root.iterdir()], [path.name])

    def test_existing_catalog_and_uri_special_characters(self):
        path = self.root / "catalog #?% 空格.sqlite3"
        with Storage(path) as store:
            identity = store.store_raw([(1, {"text": "hello"})], META)
        with Storage(path, create=False) as reopened:
            self.assertEqual(reopened.verify(identity).record_count, 1)
            self.assertEqual(list(reopened.iterate(identity)), [(1, {"text": "hello"})])
            new_id = reopened.store_raw([(2, {"text": "new"})], META)
            self.assertEqual(reopened.verify(new_id).record_count, 1)
        self.assertEqual([item.name for item in self.root.iterdir()], [path.name])

    def test_unsupported_schema_does_not_modify_database(self):
        path = self.root / "unsupported.sqlite3"
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("PRAGMA user_version=999")
            connection.commit()
        original = path.read_bytes()
        with self.assertRaisesRegex(StorageError, "unsupported storage schema version"):
            Storage(path, create=False)
        self.assertEqual(path.read_bytes(), original)

    def test_default_constructor_still_creates_parent_and_catalog(self):
        path = self.root / "new" / "catalog.sqlite3"
        with Storage(path) as store:
            identity = store.store_raw([], META)
            self.assertEqual(store.verify(identity).record_count, 0)
        self.assertTrue(path.is_file())
        with Storage(path, create=False) as reopened:
            self.assertEqual(reopened.verify(identity).record_count, 0)

    def test_existing_mode_reads_committed_data_in_active_wal(self):
        path = self.root / "wal.sqlite3"
        with Storage(path) as writer:
            self.assertEqual(writer._connection.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            writer._connection.execute("PRAGMA wal_autocheckpoint=0")
            identity = writer.store_raw([(1, {"message": "committed"})], META)
            self.assertTrue(path.with_name(path.name + "-wal").is_file())
            with Storage(path, create=False) as reader:
                self.assertEqual(reader.verify(identity).record_count, 1)
                self.assertEqual(list(reader.iterate(identity)), [(1, {"message": "committed"})])

    def test_existing_open_waits_for_initializing_transaction(self):
        path = self.root / "initializing.sqlite3"
        with Storage(path):
            pass
        with closing(sqlite3.connect(path, isolation_level=None)) as writer:
            writer.execute("PRAGMA user_version=0")
            writer.execute("BEGIN IMMEDIATE")
            writer.execute("PRAGMA user_version=1")
            started_validation = Event()
            finished = Event()
            original_connect = sqlite3.connect

            def observed_connect(*args, **kwargs):
                connection = original_connect(*args, **kwargs)
                def observe(statement):
                    if statement.upper().startswith(("BEGIN", "PRAGMA USER_VERSION")):
                        started_validation.set()
                connection.set_trace_callback(observe)
                return connection

            def open_existing():
                try:
                    with Storage(path, create=False) as reader:
                        return reader.list_artifacts()
                finally:
                    finished.set()

            with patch("signaltrail.storage.catalog.sqlite3.connect", side_effect=observed_connect):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(open_existing)
                    try:
                        self.assertTrue(started_validation.wait(5), "reader did not start validation")
                        self.assertFalse(finished.wait(0.25), "reader finished before initialization committed")
                    finally:
                        writer.execute("COMMIT")
                    self.assertEqual(future.result(timeout=5), [])


if __name__ == "__main__":
    unittest.main()

"""Verify detects tampering instead of reusing damaged artifacts."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.storage import ArtifactCorrupt, Storage

META = {"source_sha256": "c" * 64, "source_size": 9}


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "store.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.identity = self.store.store_raw([(1, {"value": "original"})], META)

    def mutate(self, sql, args):
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(sql, args)

    def test_modified_record_detected_and_not_reused(self):
        self.mutate("UPDATE records SET value=? WHERE artifact_id=?", ('{"value":"changed"}', self.identity))
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.identity)
        with self.assertRaises(ArtifactCorrupt):
            self.store.store_raw([(1, {"value": "original"})], META)

    def test_modified_metadata_detected(self):
        self.mutate("UPDATE artifacts SET metadata=? WHERE id=?", ('{}', self.identity))
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.identity)

    def test_deleted_record_detected(self):
        self.mutate("DELETE FROM records WHERE artifact_id=?", (self.identity,))
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.identity)

    def test_damaged_parent_cannot_be_used_by_child(self):
        self.mutate("UPDATE records SET value=? WHERE artifact_id=?", ('{}', self.identity))
        with self.assertRaises(ArtifactCorrupt):
            self.store.store("normalized", self.identity, {}, [(1, {})])

    def test_child_verification_checks_ancestor_content(self):
        child = self.store.store("normalized", self.identity, {}, [(1, {"value": "ok"})])
        self.mutate("UPDATE records SET value=? WHERE artifact_id=?", ('{}', self.identity))
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(child)

    def test_verify_uses_one_read_snapshot_during_concurrent_change(self):
        # WAL permits the second connection to commit while the reader keeps its
        # earlier snapshot, making this interleaving deterministic without sleeps.
        with closing(sqlite3.connect(self.path)) as conn, conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        original_get = self.store.get
        changed = False

        def changing_get(*args, **kwargs):
            nonlocal changed
            result = original_get(*args, **kwargs)
            if not changed:
                changed = True
                self.mutate("UPDATE artifacts SET metadata=? WHERE id=?", ('{}', self.identity))
            return result

        with patch.object(self.store, "get", changing_get):
            verified = self.store.verify(self.identity)
        self.assertEqual(verified.metadata, META)
        # A later transaction observes and rejects the now-damaged state.
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.identity)

    def test_snapshot_keeps_verify_and_record_read_on_same_version(self):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        with self.store.read_snapshot():
            self.store.verify(self.identity)
            self.mutate("UPDATE records SET value=? WHERE artifact_id=?", ('{}', self.identity))
            self.assertEqual(list(self.store.iterate(self.identity)), [(1, {"value": "original"})])
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.identity)

    def test_snapshot_releases_transaction_after_error(self):
        with self.assertRaisesRegex(RuntimeError, "abort"):
            with self.store.read_snapshot():
                self.store.verify(self.identity)
                raise RuntimeError("abort")
        # The subsequent write can own and commit its own transaction.
        child = self.store.store("normalized", self.identity, {}, [(1, {})])
        self.assertEqual(self.store.verify(child).parent_id, self.identity)

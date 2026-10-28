"""Verify detects tampering instead of reusing damaged artifacts."""

import sqlite3
import tempfile
from pathlib import Path
import unittest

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
        with sqlite3.connect(self.path) as connection:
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

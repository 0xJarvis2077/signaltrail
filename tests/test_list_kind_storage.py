"""Catalog filtering happens before ID-ordered pagination."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.storage import InvalidArtifact, Storage

META = {"source_sha256": "a" * 64, "source_size": 5}


class ListKindStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Storage(Path(self.temp.name) / "catalog.sqlite3")
        self.addCleanup(self.store.close)
        self.raw = [
            self.store.store_raw([(1, {"n": number})], META) for number in range(5)
        ]
        self.normalized = [
            self.store.store("normalized", parent, {}, [(1, {"n": number})])
            for number, parent in enumerate(self.raw)
        ]
        self.custom_kind = "a" + "_" * 30 + "9"
        self.custom = self.store.store(self.custom_kind, self.raw[0], {}, [])

    def ids(self, **kwargs):
        return [artifact.id for artifact in self.store.list_artifacts(**kwargs)]

    def test_filter_precedes_pagination_and_preserves_id_order(self):
        expected = sorted(self.raw)
        all_ids = sorted(self.raw + self.normalized + [self.custom])
        self.assertEqual(self.ids(kind="raw"), expected)
        self.assertNotEqual(all_ids[:2], expected[:2])
        self.assertEqual(self.ids(kind="raw", limit=2, offset=0), expected[:2])
        self.assertEqual(self.ids(kind="raw", limit=2, offset=2), expected[2:4])
        self.assertEqual(self.ids(kind="raw", limit=2, offset=4), expected[4:])
        self.assertEqual(self.ids(kind="raw", limit=2, offset=5), [])
        self.assertEqual(self.ids(kind="normalized"), sorted(self.normalized))

    def test_custom_and_empty_matches_do_not_affect_default_list(self):
        all_ids = sorted(self.raw + self.normalized + [self.custom])
        self.assertEqual(self.ids(kind=self.custom_kind), [self.custom])
        self.assertEqual(self.ids(kind="unknown"), [])
        self.assertEqual(self.ids(kind="a"), [])
        self.assertEqual(self.ids(), all_ids)
        self.assertEqual(self.ids(kind=None), all_ids)
        self.assertEqual(self.ids(limit=3, offset=2), all_ids[2:5])

    def test_invalid_kinds_are_rejected(self):
        for kind in (
            "", "Raw", "0raw", "a" * 33, "a.b", "raw' OR 1=1--", 1, True, [], {}
        ):
            with self.subTest(kind=kind), self.assertRaises(InvalidArtifact):
                self.store.list_artifacts(kind=kind)

    def test_pagination_limits_apply_with_kind_filter(self):
        for kwargs in (
            {"limit": 0},
            {"limit": 1001},
            {"limit": True},
            {"limit": 1.5},
            {"offset": -1},
            {"offset": 2**63},
            {"offset": False},
            {"offset": 1.5},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArtifact):
                self.store.list_artifacts(kind="raw", **kwargs)
        self.assertEqual(self.ids(kind="raw", limit=1000), sorted(self.raw))
        self.assertEqual(self.ids(kind="raw", offset=2**63 - 1), [])

    def test_filter_and_metadata_share_wal_snapshot(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        original_get = self.store.get
        for outer_transaction in (False, True):
            with self.subTest(outer_transaction=outer_transaction):
                expected = self.ids(kind="raw")
                changed_id = expected[0]
                changed = False

                def change_before_get(*args, **kwargs):
                    nonlocal changed
                    if not changed:
                        changed = True
                        with closing(sqlite3.connect(self.store.path)) as conn, conn:
                            conn.execute(
                                "UPDATE artifacts SET kind=? WHERE id=?",
                                ("normalized", changed_id),
                            )
                    return original_get(*args, **kwargs)

                if outer_transaction:
                    self.store._connection.execute("BEGIN")
                try:
                    with patch.object(self.store, "get", side_effect=change_before_get):
                        listed = self.store.list_artifacts(kind="raw")
                    self.assertTrue(changed)
                    self.assertEqual([artifact.id for artifact in listed], expected)
                    self.assertTrue(all(artifact.kind == "raw" for artifact in listed))
                    if outer_transaction:
                        self.assertTrue(self.store._connection.in_transaction)
                finally:
                    if outer_transaction:
                        self.store._connection.rollback()
                self.assertEqual(self.ids(kind="raw"), expected[1:])

    def test_error_preserves_transaction_ownership(self):
        for outer_transaction in (False, True):
            with self.subTest(outer_transaction=outer_transaction):
                if outer_transaction:
                    self.store._connection.execute("BEGIN")
                    self.store._connection.execute(
                        "UPDATE artifacts SET metadata=? WHERE id=?",
                        ('{"pending":true}', self.raw[0]),
                    )
                try:
                    with (
                        patch.object(
                            self.store, "get", side_effect=RuntimeError("read failed")
                        ),
                        self.assertRaisesRegex(RuntimeError, "read failed"),
                    ):
                        self.store.list_artifacts(kind="raw")
                    self.assertEqual(
                        self.store._connection.in_transaction, outer_transaction
                    )
                    if outer_transaction:
                        self.assertEqual(
                            self.store.get(self.raw[0]).metadata, {"pending": True}
                        )
                finally:
                    if outer_transaction:
                        self.store._connection.rollback()
                self.assertFalse(self.store._connection.in_transaction)
                self.assertEqual(self.store.get(self.raw[0]).metadata, META)
                self.assertEqual(self.ids(kind="raw"), sorted(self.raw))


if __name__ == "__main__":
    unittest.main()

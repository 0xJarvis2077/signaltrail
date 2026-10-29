"""Normalization comparison respects budgets and a verified read snapshot."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.normalize.compare import compare
from signaltrail.normalize.config import parse_config
from signaltrail.normalize.service import NormalizeError
from signaltrail.storage import ArtifactCorrupt, Limits, Storage

META = {"source_sha256": "a" * 64, "source_size": 10}
RECIPE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": None,
    "severity_map": {"info": "info"},
    "on_error": "quarantine",
}


class NormalizeCompareLimitsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "workspace.sqlite3"
        self.left = parse_config(RECIPE)
        self.right = parse_config({**RECIPE, "entity": "/other"})
        rows = [
            (line, {"time": "2026-01-01T00:00:00Z", "level": "info", "host": "a"})
            for line in range(1, 4)
        ]
        with Storage(self.path, Limits(records=10)) as writer:
            self.raw = writer.store_raw(rows, META)
            self.empty = writer.store_raw([], META)
            header = writer.get(self.raw)
            self.record_count = header.record_count
            self.byte_count = header.byte_count

    def test_record_and_byte_budgets_reject_larger_valid_artifacts(self):
        for limits in (
            Limits(records=self.record_count - 1),
            Limits(total_bytes=self.byte_count - 1),
        ):
            with self.subTest(limits=limits), Storage(self.path, limits) as store:
                before = store._connection.total_changes
                ids = [item.id for item in store.list_artifacts()]
                with self.assertRaises(NormalizeError):
                    compare(store, self.raw, self.left, self.right)
                self.assertEqual(store._connection.total_changes, before)
                self.assertEqual([item.id for item in store.list_artifacts()], ids)
                self.assertFalse(store._connection.in_transaction)

    def test_exact_limits_normal_and_empty_results(self):
        limits = Limits(records=self.record_count, total_bytes=self.byte_count)
        with Storage(self.path, limits) as store:
            before = store._connection.total_changes
            ids = [item.id for item in store.list_artifacts()]
            result = compare(store, self.raw, self.left, self.right)
            self.assertEqual(result["event_count"], self.record_count)
            self.assertEqual(result["changed_events"], self.record_count)
            self.assertEqual(result["fields"]["entity"]["worsened"], self.record_count)
            empty = compare(store, self.empty, self.left, self.right)
            self.assertEqual(empty["event_count"], 0)
            self.assertEqual(empty["changed_events"], 0)
            self.assertEqual(empty["samples"], [])
            self.assertEqual(store._connection.total_changes, before)
            self.assertEqual([item.id for item in store.list_artifacts()], ids)

    def test_extra_rows_after_verification_are_rejected_and_iterator_closed(self):
        with Storage(self.path, Limits(records=self.record_count)) as store:
            original_iterate = store.iterate
            closed = []

            def extra_row(*args, **kwargs):
                try:
                    yield from original_iterate(*args, **kwargs)
                    yield self.record_count + 1, {}
                finally:
                    closed.append(True)

            before = store._connection.total_changes
            with (
                patch.object(store, "iterate", side_effect=extra_row),
                self.assertRaises(NormalizeError),
            ):
                compare(store, self.raw, self.left, self.right)
            self.assertEqual(closed, [True])
            self.assertEqual(store._connection.total_changes, before)
            self.assertFalse(store._connection.in_transaction)

    def test_underreported_header_is_rejected_by_integrity_verification(self):
        limits = Limits(records=self.record_count, total_bytes=self.byte_count)
        for column, incorrect, original in (
            ("record_count", self.record_count - 1, self.record_count),
            ("byte_count", self.byte_count - 1, self.byte_count),
        ):
            with self.subTest(column=column), Storage(self.path, limits) as store:
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        f"UPDATE artifacts SET {column}=? WHERE id=?",
                        (incorrect, self.raw),
                    )
                try:
                    before = store._connection.total_changes
                    with self.assertRaises(ArtifactCorrupt):
                        compare(store, self.raw, self.left, self.right)
                    self.assertEqual(store._connection.total_changes, before)
                    self.assertFalse(store._connection.in_transaction)
                finally:
                    with closing(sqlite3.connect(self.path)) as connection, connection:
                        connection.execute(
                            f"UPDATE artifacts SET {column}=? WHERE id=?",
                            (original, self.raw),
                        )

    def test_budget_verification_and_rows_share_a_wal_snapshot(self):
        with Storage(self.path) as store:
            self.assertEqual(
                store._connection.execute("PRAGMA journal_mode=WAL").fetchone()[0],
                "wal",
            )
            original_verify = store.verify

            def change_after_verify(artifact_id, expected_kind=None):
                result = original_verify(artifact_id, expected_kind)
                with closing(sqlite3.connect(self.path)) as other, other:
                    other.execute(
                        "UPDATE records SET value='{}' WHERE artifact_id=? AND position=0",
                        (self.raw,),
                    )
                return result

            with patch.object(store, "verify", side_effect=change_after_verify):
                result = compare(store, self.raw, self.left, self.right)
            self.assertEqual(result["event_count"], self.record_count)
            self.assertEqual(result["fields"]["entity"]["worsened"], self.record_count)
            with self.assertRaises(ArtifactCorrupt):
                store.verify(self.raw, "raw")


if __name__ == "__main__":
    unittest.main()

"""Comparison of mapping recipes over the same verified raw snapshot."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.normalize.compare import compare
from signaltrail.normalize.config import parse_config
from signaltrail.normalize.service import NormalizeError
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

SOURCE = {"source_sha256": "c" * 64, "source_size": 99}
BASE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": "/message",
    "severity_map": {"info": "info", "error": "error"},
    "on_error": "quarantine",
}


class NormalizeCompareTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "workspace.sqlite3"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.left = parse_config(BASE)
        self.right = parse_config(
            {
                **BASE,
                "timestamp": "/new_time",
                "entity": "/new_host",
                "severity_map": {"info": "warning", "error": "error"},
            }
        )

    def test_complete_counts_bounded_samples_and_no_event_value_leak(self) -> None:
        rows = [
            (
                2,
                {
                    "time": "not-time",
                    "new_time": "2026-01-01T00:00:00Z",
                    "level": "info",
                    "host": "private-host",
                    "message": "secret-message",
                },
            ),
            (
                9,
                {
                    "time": "2026-01-01T00:00:00Z",
                    "new_time": "bad",
                    "level": "error",
                    "new_host": "private-alt",
                    "message": "secret-message",
                },
            ),
            (
                15,
                {
                    "time": "bad",
                    "new_time": None,
                    "level": "error",
                    "host": "x",
                    "new_host": "x",
                    "message": "secret-message",
                },
            ),
        ]
        raw = self.store.store_raw(rows, SOURCE)
        before = self.store._connection.total_changes
        artifacts = [item.id for item in self.store.list_artifacts()]
        report = compare(self.store, raw, self.left, self.right, sample_limit=1)
        self.assertEqual(report["raw_id"], raw)
        self.assertEqual(report["left_config"], self.left.as_dict())
        self.assertEqual(report["right_config"], self.right.as_dict())
        self.assertEqual(report["event_count"], 3)
        self.assertEqual(report["changed_events"], 3)
        self.assertEqual(report["improved_events"], 2)
        self.assertEqual(report["worsened_events"], 2)
        self.assertEqual(report["left_events_with_issues"], 3)
        self.assertEqual(report["right_events_with_issues"], 3)
        self.assertEqual(
            report["fields"]["timestamp"],
            {
                "changed": 3,
                "left_issues": 2,
                "right_issues": 2,
                "improved": 1,
                "worsened": 1,
                "issue_code_changed": 1,
            },
        )
        self.assertEqual(report["fields"]["severity"]["changed"], 1)
        self.assertEqual(report["fields"]["entity"]["improved"], 1)
        self.assertEqual(report["fields"]["entity"]["worsened"], 1)
        self.assertEqual(
            report["samples"],
            [
                {
                    "line": 2,
                    "fields": ["timestamp", "severity", "entity"],
                    "improved": ["timestamp"],
                    "worsened": ["entity"],
                }
            ],
        )
        self.assertEqual(report["omitted_samples"], 2)
        encoded = json.dumps(report)
        for secret in ("secret-message", "private-host", "private-alt", "not-time"):
            self.assertNotIn(secret, encoded)
        self.assertEqual(self.store._connection.total_changes, before)
        self.assertEqual([item.id for item in self.store.list_artifacts()], artifacts)

    def test_same_recipe_and_empty_input_have_exact_zero_counts(self) -> None:
        for rows in ([], [(4, {"time": None})]):
            with self.subTest(rows=rows):
                raw = self.store.store_raw(rows, SOURCE)
                result = compare(self.store, raw, self.left, self.left)
                self.assertEqual(result["event_count"], len(rows))
                self.assertEqual(result["changed_events"], 0)
                self.assertEqual(result["samples"], [])
                self.assertEqual(result["omitted_samples"], 0)
                self.assertTrue(
                    all(value["changed"] == 0 for value in result["fields"].values())
                )

    def test_zero_samples_and_fail_policy_still_count_all_rows(self) -> None:
        raw = self.store.store_raw([(1, {"time": "bad"}), (3, {"time": "bad"})], SOURCE)
        strict = parse_config({**BASE, "on_error": "fail"})
        report = compare(self.store, raw, strict, self.right, sample_limit=0)
        self.assertEqual(report["event_count"], 2)
        self.assertEqual(report["changed_events"], 2)
        self.assertEqual(report["samples"], [])
        self.assertEqual(report["omitted_samples"], 2)

    def test_invalid_limit_and_configuration_rejected_without_writes(self) -> None:
        raw = self.store.store_raw([], SOURCE)
        before = self.store._connection.total_changes
        for bad in (-1, 1001, True, 1.5):
            with self.subTest(bad=bad), self.assertRaises(NormalizeError):
                compare(self.store, raw, self.left, self.right, bad)
        with self.assertRaises(NormalizeError):
            compare(self.store, raw, {}, self.right)
        self.assertEqual(self.store._connection.total_changes, before)

    def test_missing_wrong_kind_or_corrupt_parent_is_rejected(self) -> None:
        with self.assertRaises(ArtifactNotFound):
            compare(self.store, "f" * 64, self.left, self.right)
        raw = self.store.store_raw([(1, {"message": "original"})], SOURCE)
        child = self.store.store("normalized", raw, {}, [])
        with self.assertRaisesRegex(InvalidArtifact, "expected raw"):
            compare(self.store, child, self.left, self.right)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (raw,)
            )
        with self.assertRaises(ArtifactCorrupt):
            compare(self.store, raw, self.left, self.right)

    def test_verification_and_iteration_use_same_sqlite_snapshot(self) -> None:
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        raw = self.store.store_raw(
            [(1, {"time": "bad", "new_time": "2026-01-01T00:00:00Z"})], SOURCE
        )
        original_verify = self.store.verify

        def modify_after_verification(artifact_id, expected_kind=None):
            result = original_verify(artifact_id, expected_kind)
            with closing(sqlite3.connect(self.path)) as other, other:
                other.execute(
                    "UPDATE records SET value='{}' WHERE artifact_id=?", (raw,)
                )
            return result

        with patch.object(self.store, "verify", side_effect=modify_after_verification):
            report = compare(self.store, raw, self.left, self.right)
        self.assertEqual(report["fields"]["timestamp"]["improved"], 1)
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(raw, "raw")


if __name__ == "__main__":
    unittest.main()

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.normalize.config import NormalizeConfig, parse_config
from signaltrail.normalize.event import normalize_event
from signaltrail.normalize.preview import preview
from signaltrail.normalize.service import NormalizeError
from signaltrail.storage import ArtifactCorrupt, InvalidArtifact, Limits, Storage


def recipe(policy="quarantine"):
    return parse_config(
        {
            "version": 1,
            "timestamp": "/time",
            "severity": "/level",
            "entity": "/host",
            "message": None,
            "severity_map": {"WARN": "warning"},
            "on_error": policy,
        }
    )


def raw_rows():
    return [
        (1, {"time": "2026-01-01T00:00:00Z", "level": "WARN", "host": "private-1"}),
        (2, {"level": "WARN", "host": None, "secret": "never-show-this"}),
        (3, {"time": "invalid-secret", "level": "unknown-secret", "host": "private-3"}),
        (4, {"time": "2026-01-02T00:00:00Z", "level": "WARN", "host": "private-4"}),
    ]


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "catalog.sqlite3"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)

    def raw(self, rows):
        return self.store.store_raw(rows, {"source_sha256": "0" * 64, "source_size": 0})

    def test_complete_counts_samples_are_bounded_and_do_not_disclose_values(self):
        artifact = self.raw(raw_rows())
        before = self.store.list_artifacts()
        for policy in ("fail", "quarantine"):
            report = preview(self.store, artifact, recipe(policy), sample_limit=1)
            self.assertEqual(report["raw_id"], artifact)
            self.assertEqual(report["config"], recipe(policy).as_dict())
            self.assertEqual(
                (report["total"], report["accepted"], report["with_issues"]), (4, 2, 2)
            )
            self.assertEqual(
                report["issue_counts"],
                {
                    "entity": {"null": 1},
                    "severity": {"unknown_severity": 1},
                    "timestamp": {"invalid_timestamp": 1, "missing": 1},
                },
            )
            self.assertEqual(
                report["samples"],
                [
                    {
                        "line": 2,
                        "issues": [
                            {"field": "timestamp", "code": "missing"},
                            {"field": "entity", "code": "null"},
                        ],
                    }
                ],
            )
            self.assertTrue(report["samples_truncated"])
            text = json.dumps(report)
            for secret in (
                "never-show-this",
                "private-1",
                "private-3",
                "invalid-secret",
            ):
                self.assertNotIn(secret, text)
        self.assertEqual(self.store.list_artifacts(), before)

    def test_zero_samples_still_scans_all_and_empty_input_is_valid(self):
        artifact = self.raw(raw_rows())
        report = preview(self.store, artifact, recipe(), sample_limit=0)
        self.assertEqual(report["samples"], [])
        self.assertTrue(report["samples_truncated"])
        self.assertEqual(report["with_issues"], 2)
        empty = preview(self.store, self.raw([]), recipe(), sample_limit=0)
        self.assertEqual(
            (empty["total"], empty["accepted"], empty["with_issues"]), (0, 0, 0)
        )
        self.assertFalse(empty["samples_truncated"])
        self.assertEqual(empty["issue_counts"], {})

    def test_parent_type_and_damaged_raw_fail_closed(self):
        artifact = self.raw(raw_rows())
        other = self.store.store("other", artifact, {}, [])
        with self.assertRaises(InvalidArtifact):
            preview(self.store, other, recipe())
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(
                "UPDATE records SET value=? WHERE artifact_id=? AND position=0",
                ('{"x":1}', artifact),
            )
        with self.assertRaises(ArtifactCorrupt):
            preview(self.store, artifact, recipe())

    def test_limits_and_invalid_config_are_explicit(self):
        artifact = self.raw(raw_rows())
        for limit in (-1, 1001, True, 1.5):
            with self.subTest(limit=limit), self.assertRaises(NormalizeError):
                preview(self.store, artifact, recipe(), sample_limit=limit)
        with self.assertRaises(NormalizeError):
            preview(self.store, artifact, {})
        self.store.limits = Limits(records=3)
        with self.assertRaisesRegex(NormalizeError, "resource limits"):
            preview(self.store, artifact, recipe())

    def test_exception_closes_read_snapshot_and_leaves_no_artifact(self):
        artifact = self.raw(raw_rows())
        before = self.store.list_artifacts()
        with patch(
            "signaltrail.normalize.preview.normalize_event",
            side_effect=RuntimeError("test failure"),
        ), self.assertRaisesRegex(RuntimeError, "test failure"):
            preview(self.store, artifact, recipe())
        self.assertEqual(self.store.list_artifacts(), before)
        self.raw([(1, {"new": "value"})])

    def test_mutable_direct_config_is_snapshotted_before_scanning(self):
        artifact = self.raw(raw_rows())
        aliases = {"WARN": "warning"}
        config = NormalizeConfig("/time", "/level", "/host", None, aliases, "fail")

        def change_original(raw, line, frozen):
            aliases["WARN"] = "error"
            return normalize_event(raw, line, frozen)

        with patch(
            "signaltrail.normalize.preview.normalize_event", side_effect=change_original
        ):
            report = preview(self.store, artifact, config)
        self.assertEqual(report["config"]["severity_map"], {"warn": "warning"})
        self.assertEqual(report["accepted"], 2)


if __name__ == "__main__":
    unittest.main()

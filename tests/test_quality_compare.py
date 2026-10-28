import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.normalize.config import parse_config
from signaltrail.normalize.service import normalize
from signaltrail.quality.compare import compare_quality
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.rules import QualityEvaluator
from signaltrail.quality.service import QualityServiceError
from signaltrail.storage import ArtifactCorrupt, InvalidArtifact, Limits, Storage


def normalizer():
    return parse_config(
        {
            "version": 1,
            "timestamp": "/time",
            "severity": "/level",
            "entity": "/host",
            "message": "/message",
            "severity_map": {"info": "info"},
            "on_error": "quarantine",
        }
    )


def quality(field):
    return parse_quality_config(
        {
            "version": 1,
            "rules": [
                {"id": "identity", "op": "unique", "fields": [field]},
                {
                    "id": "allowed",
                    "op": "enum",
                    "field": "severity",
                    "values": ["info", "private-enum-value"],
                },
            ],
        }
    )


def source_rows():
    return [
        (
            1,
            {
                "time": "2026-01-01T00:00:00Z",
                "level": "info",
                "host": "hidden-A",
                "message": "hidden-X",
            },
        ),
        (
            2,
            {
                "time": "2026-01-01T00:00:00Z",
                "level": "info",
                "host": "hidden-A",
                "message": "hidden-Y",
            },
        ),
        (
            3,
            {
                "time": "2026-01-01T00:00:00Z",
                "level": "info",
                "host": "hidden-B",
                "message": "hidden-X",
            },
        ),
        (
            4,
            {
                "time": "not-a-time",
                "level": "info",
                "host": "hidden-C",
                "message": "hidden-Y",
            },
        ),
    ]


class QualityCompareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "events.sqlite3"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.raw = self.store.store_raw(
            source_rows(), {"source_sha256": "0" * 64, "source_size": 0}
        )
        self.normalized = normalize(self.store, self.raw, normalizer())

    def test_comparison_uses_independent_unique_state_and_redacts_values(self):
        before = self.store.list_artifacts()
        report = compare_quality(
            self.store,
            self.normalized,
            quality("entity"),
            quality("message"),
            sample_limit=1,
        )
        self.assertEqual(report["normalized_id"], self.normalized)
        self.assertEqual(
            (
                report["event_count"],
                report["improved"],
                report["worsened"],
                report["unchanged"],
            ),
            (4, 1, 1, 2),
        )
        self.assertEqual(
            (report["left"]["accepted"], report["left"]["quarantined"]), (2, 2)
        )
        self.assertEqual(
            (report["right"]["accepted"], report["right"]["quarantined"]), (2, 2)
        )
        self.assertIn(
            {"rule_id": "identity", "field": "entity", "code": "duplicate", "count": 1},
            report["left"]["violations"],
        )
        self.assertIn(
            {
                "rule_id": "identity",
                "field": "message",
                "code": "duplicate",
                "count": 2,
            },
            report["right"]["violations"],
        )
        self.assertEqual(report["samples"], [{"line": 2, "change": "improved"}])
        self.assertEqual(report["omitted_samples"], 1)
        for secret in ("hidden-A", "hidden-X", "not-a-time", "private-enum-value"):
            self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(self.store.list_artifacts(), before)

    def test_empty_input_and_zero_sample_limit(self):
        report = compare_quality(
            self.store,
            self.normalized,
            quality("entity"),
            quality("message"),
            sample_limit=0,
        )
        self.assertEqual(report["samples"], [])
        self.assertEqual(report["omitted_samples"], 2)
        raw = self.store.store_raw([], {"source_sha256": "1" * 64, "source_size": 0})
        normalized = normalize(self.store, raw, normalizer())
        empty = compare_quality(
            self.store, normalized, quality("entity"), quality("message"), 0
        )
        self.assertEqual(
            (
                empty["event_count"],
                empty["improved"],
                empty["worsened"],
                empty["unchanged"],
            ),
            (0, 0, 0, 0),
        )
        self.assertEqual(empty["left"]["violations"], [])
        self.assertEqual(empty["omitted_samples"], 0)

    def test_wrong_type_damaged_input_and_bounds_fail_without_writes(self):
        before = self.store.list_artifacts()
        with self.assertRaises(InvalidArtifact):
            compare_quality(self.store, self.raw, quality("entity"), quality("message"))
        for invalid in (-1, 1001, True, 1.5):
            with self.subTest(invalid=invalid), self.assertRaises(QualityServiceError):
                compare_quality(
                    self.store,
                    self.normalized,
                    quality("entity"),
                    quality("message"),
                    invalid,
                )
        with self.assertRaises(QualityServiceError):
            compare_quality(self.store, self.normalized, {}, quality("message"))
        self.store.limits = Limits(records=3)
        with self.assertRaisesRegex(QualityServiceError, "limits"):
            compare_quality(
                self.store, self.normalized, quality("entity"), quality("message")
            )
        self.store.limits = Limits()
        self.assertEqual(self.store.list_artifacts(), before)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value=? WHERE artifact_id=? AND position=0",
                ('{"tampered":true}', self.normalized),
            )
        with self.assertRaises(ArtifactCorrupt):
            compare_quality(
                self.store, self.normalized, quality("entity"), quality("message")
            )

    def test_hash_valid_but_forged_normalization_is_rejected_by_replay(self):
        header = self.store.get(self.normalized, "normalized")
        rows = list(self.store.iterate(self.normalized, "normalized"))
        rows[0][1]["severity"] = "error"
        forged = self.store.store("normalized", self.raw, header.metadata, rows)
        self.store.verify(forged, "normalized")
        before = self.store.list_artifacts()
        with self.assertRaisesRegex(QualityServiceError, "semantic replay"):
            compare_quality(self.store, forged, quality("entity"), quality("message"))
        self.assertEqual(self.store.list_artifacts(), before)

    def test_exception_releases_read_snapshot_and_leaves_no_artifact(self):
        before = self.store.list_artifacts()
        with patch(
            "signaltrail.quality.compare.QualityEvaluator.check",
            side_effect=RuntimeError("failure"),
        ), self.assertRaisesRegex(RuntimeError, "failure"):
            compare_quality(
                self.store, self.normalized, quality("entity"), quality("message")
            )
        self.assertEqual(self.store.list_artifacts(), before)
        self.store.store_raw([], {"source_sha256": "1" * 64, "source_size": 0})

    def test_replay_verification_and_both_evaluators_share_read_snapshot(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        original = QualityEvaluator.check
        changed = False

        def race(evaluator, event):
            nonlocal changed
            if not changed:
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value=? WHERE artifact_id=? AND position=2",
                        ('{"changed":true}', self.normalized),
                    )
                changed = True
            return original(evaluator, event)

        with patch.object(QualityEvaluator, "check", race):
            report = compare_quality(
                self.store, self.normalized, quality("entity"), quality("message")
            )
        self.assertTrue(changed)
        self.assertEqual(
            (report["improved"], report["worsened"], report["unchanged"]), (1, 1, 2)
        )
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.normalized, "normalized")

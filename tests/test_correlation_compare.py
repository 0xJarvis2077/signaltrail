import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.correlation.compare import compare_correlation
from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.engine import CorrelationEngine
from signaltrail.correlation.service import CorrelationServiceError
from signaltrail.normalize.config import parse_config
from signaltrail.normalize.service import normalize
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.service import QualityServiceError, validate
from signaltrail.storage import ArtifactCorrupt, InvalidArtifact, Storage


def config(seconds):
    return parse_correlation_config({"version": 1, "window_seconds": seconds})


def normalize_config():
    return parse_config(
        {
            "version": 1,
            "timestamp": "/time",
            "severity": "/level",
            "entity": "/host",
            "message": None,
            "severity_map": {"info": "info"},
            "on_error": "quarantine",
        }
    )


def quality_config():
    return parse_quality_config(
        {
            "version": 1,
            "rules": [
                {"id": "host-required", "op": "required", "field": "entity"},
            ],
        }
    )


def rows():
    return [
        (1, {"time": "2026-01-01T00:00:20Z", "level": "info", "host": "secret-host"}),
        (2, {"time": "2026-01-01T00:01:10Z", "level": "info", "host": "secret-host"}),
        (3, {"time": "2026-01-01T00:01:40Z", "level": "info", "host": "secret-host"}),
        (4, {"time": "bad-private-time", "level": "info", "host": "secret-host"}),
    ]


class CorrelationCompareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "events.sqlite3"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.validated = self.pipeline(rows())

    def pipeline(self, items):
        raw = self.store.store_raw(items, {"source_sha256": "0" * 64, "source_size": 0})
        normalized = normalize(self.store, raw, normalize_config())
        return validate(self.store, normalized, quality_config())

    def test_overlap_counts_split_merge_and_value_free_samples(self):
        before = self.store.list_artifacts()
        report = compare_correlation(
            self.store, self.validated, config(60), config(90), 2
        )
        self.assertEqual(
            (
                report["input_events"],
                report["accepted_events"],
                report["quarantined_events"],
            ),
            (4, 3, 1),
        )
        self.assertEqual((report["changed_events"], report["unchanged_events"]), (3, 0))
        self.assertEqual((report["split_events"], report["merged_events"]), (2, 2))
        self.assertEqual((report["split_groups"], report["merged_groups"]), (1, 1))
        self.assertEqual(report["left"]["group_count"], 2)
        self.assertEqual(report["right"]["window_count"], 2)
        self.assertEqual(
            report["left"]["group_size_distribution"],
            [{"size": 1, "groups": 1}, {"size": 2, "groups": 1}],
        )
        self.assertEqual(
            report["samples"],
            [
                {"line": 1, "split": False, "merged": True},
                {"line": 2, "split": True, "merged": True},
            ],
        )
        self.assertEqual(report["omitted_samples"], 1)
        self.assertNotEqual(
            report["left"]["config_sha256"], report["right"]["config_sha256"]
        )
        for secret in ("secret-host", "bad-private-time", "2026-01-01"):
            self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(self.store.list_artifacts(), before)

    def test_same_recipe_and_same_singleton_membership_show_no_change(self):
        report = compare_correlation(
            self.store, self.validated, config(60), config(60), 0
        )
        self.assertEqual(
            (
                report["changed_events"],
                report["unchanged_events"],
                report["omitted_samples"],
            ),
            (0, 3, 0),
        )
        self.assertEqual(report["left"], report["right"])
        one = self.pipeline(rows()[:1])
        singleton = compare_correlation(self.store, one, config(60), config(90))
        self.assertEqual(singleton["changed_events"], 0)
        self.assertEqual(singleton["unchanged_events"], 1)

    def test_empty_and_zero_samples(self):
        empty = self.pipeline([])
        report = compare_correlation(self.store, empty, config(60), config(90), 0)
        self.assertEqual(
            (
                report["input_events"],
                report["accepted_events"],
                report["changed_events"],
            ),
            (0, 0, 0),
        )
        self.assertEqual(report["left"]["group_size_distribution"], [])
        self.assertEqual(report["samples"], [])
        full = compare_correlation(
            self.store, self.validated, config(60), config(90), 0
        )
        self.assertEqual(full["samples"], [])
        self.assertEqual(full["omitted_samples"], 3)

    def test_invalid_config_type_limits_parent_and_corruption(self):
        for limit in (-1, 1001, True, 1.0):
            with self.subTest(limit=limit), self.assertRaises(CorrelationServiceError):
                compare_correlation(
                    self.store, self.validated, config(60), config(90), limit
                )
        with self.assertRaises(CorrelationServiceError):
            compare_correlation(self.store, self.validated, {}, config(90))
        with self.assertRaises(InvalidArtifact):
            compare_correlation(
                self.store,
                self.store.get(self.validated).parent_id,
                config(60),
                config(90),
            )
        with (
            patch("signaltrail.correlation.compare._MAX_ROWS", 2),
            self.assertRaisesRegex(CorrelationServiceError, "budget"),
        ):
            compare_correlation(self.store, self.validated, config(60), config(90))
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value=? WHERE artifact_id=? AND position=0",
                ('{"bad":true}', self.validated),
            )
        with self.assertRaises(ArtifactCorrupt):
            compare_correlation(self.store, self.validated, config(60), config(90))

    def test_hash_valid_forged_quality_decision_is_rejected(self):
        header = self.store.get(self.validated, "validated")
        records = list(self.store.iterate(self.validated, "validated"))
        records[0][1]["status"] = "quarantined"
        records[0][1]["violations"] = [
            {"rule_id": "host-required", "field": "entity", "code": "required"}
        ]
        forged = self.store.store(
            "validated", header.parent_id, header.metadata, records
        )
        self.store.verify(forged, "validated")
        before = self.store.list_artifacts()
        with self.assertRaises(QualityServiceError):
            compare_correlation(self.store, forged, config(60), config(90))
        self.assertEqual(self.store.list_artifacts(), before)

    def test_exception_releases_snapshot_and_preserves_artifact_set(self):
        before = self.store.list_artifacts()
        with patch(
            "signaltrail.correlation.compare.CorrelationEngine.add",
            side_effect=RuntimeError("failure"),
        ), self.assertRaisesRegex(RuntimeError, "failure"):
            compare_correlation(self.store, self.validated, config(60), config(90))
        self.assertEqual(self.store.list_artifacts(), before)
        self.store.store_raw([], {"source_sha256": "1" * 64, "source_size": 0})

    def test_quality_replay_and_comparison_share_a_sqlite_snapshot(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        original = CorrelationEngine.add
        changed = False

        def race(engine, line, event):
            nonlocal changed
            if not changed:
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value=? WHERE artifact_id=? AND position=2",
                        ('{"changed":true}', self.validated),
                    )
                changed = True
            return original(engine, line, event)

        with patch.object(CorrelationEngine, "add", race):
            report = compare_correlation(
                self.store, self.validated, config(60), config(90)
            )
        self.assertTrue(changed)
        self.assertEqual(
            (report["changed_events"], report["split_events"], report["merged_events"]),
            (3, 2, 2),
        )
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.validated, "validated")

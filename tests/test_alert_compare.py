import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts.compare import compare_alerts
from signaltrail.alerts.config import parse_alert_config
from signaltrail.alerts.engine import AlertEngine
from signaltrail.alerts.service import AlertServiceError
from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.service import CorrelationServiceError, correlate
from signaltrail.normalize.config import parse_config
from signaltrail.normalize.service import normalize
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.service import validate
from signaltrail.storage import ArtifactCorrupt, InvalidArtifact, Storage


def recipe(side):
    shared = {
        "id": "shared",
        "severity": "error",
        "min_count": 1,
        "level": "error" if side == "left" else "critical",
    }
    stable = {"id": "stable", "severity": "info", "min_count": 1, "level": "info"}
    extra = (
        {"id": "removed", "severity": "info", "min_count": 1, "level": "info"}
        if side == "left"
        else {"id": "added", "severity": "error", "min_count": 2, "level": "critical"}
    )
    return parse_alert_config({"version": 1, "rules": [shared, extra, stable]})


def raw_rows():
    return [
        (
            1,
            {
                "time": "2026-01-01T00:00:01Z",
                "level": "error",
                "host": "secret-A",
                "message": "private-message",
            },
        ),
        (
            2,
            {
                "time": "2026-01-01T00:00:02Z",
                "level": "error",
                "host": "secret-A",
                "message": "private-message",
            },
        ),
        (
            3,
            {
                "time": "2026-01-01T00:00:03Z",
                "level": "error",
                "host": "secret-B",
                "message": "private-message",
            },
        ),
        (
            4,
            {
                "time": "2026-01-01T00:00:04Z",
                "level": "info",
                "host": "secret-B",
                "message": "private-message",
            },
        ),
        (
            5,
            {
                "time": "2026-01-01T00:00:05Z",
                "level": "info",
                "host": "secret-C",
                "message": "private-message",
            },
        ),
    ]


class AlertCompareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "catalog.sqlite3"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.correlated = self.pipeline(raw_rows())

    def pipeline(self, rows):
        raw = self.store.store_raw(rows, {"source_sha256": "0" * 64, "source_size": 0})
        mapping = parse_config(
            {
                "version": 1,
                "timestamp": "/time",
                "severity": "/level",
                "entity": "/host",
                "message": "/message",
                "severity_map": {"info": "info", "error": "error"},
                "on_error": "quarantine",
            }
        )
        normalized = normalize(self.store, raw, mapping)
        quality = parse_quality_config(
            {
                "version": 1,
                "rules": [{"id": "host", "op": "required", "field": "entity"}],
            }
        )
        validated = validate(self.store, normalized, quality)
        return correlate(
            self.store,
            validated,
            parse_correlation_config({"version": 1, "window_seconds": 60}),
        )

    def test_added_removed_changed_unchanged_and_redacted_samples(self):
        before = self.store.list_artifacts()
        report = compare_alerts(
            self.store, self.correlated, recipe("left"), recipe("right"), 1
        )
        self.assertEqual(report["group_count"], 3)
        self.assertEqual(
            (report["left"]["alert_count"], report["right"]["alert_count"]), (6, 5)
        )
        self.assertEqual(
            (
                report["left"]["groups_with_alerts"],
                report["right"]["groups_with_alerts"],
            ),
            (3, 3),
        )
        self.assertEqual(
            report["left"]["by_rule"], {"removed": 2, "shared": 2, "stable": 2}
        )
        self.assertEqual(report["right"]["by_level"], {"critical": 3, "info": 2})
        self.assertEqual(
            (
                report["added_alerts"],
                report["removed_alerts"],
                report["changed_alerts"],
                report["unchanged_alerts"],
            ),
            (1, 2, 2, 2),
        )
        self.assertEqual((report["changed_groups"], report["unchanged_groups"]), (3, 0))
        self.assertEqual(
            report["samples"],
            [{"line": 1, "added": ["added"], "removed": [], "changed": ["shared"]}],
        )
        self.assertEqual(report["omitted_samples"], 2)
        self.assertNotEqual(
            report["left"]["config_sha256"], report["right"]["config_sha256"]
        )
        for secret in (
            "secret-A",
            "secret-B",
            "private-message",
            "2026-01-01",
            "observed",
            "threshold",
        ):
            self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(self.store.list_artifacts(), before)

    def test_identical_recipes_zero_samples_and_empty_input(self):
        same = compare_alerts(
            self.store, self.correlated, recipe("left"), recipe("left"), 0
        )
        self.assertEqual(
            (
                same["added_alerts"],
                same["removed_alerts"],
                same["changed_alerts"],
                same["unchanged_alerts"],
            ),
            (0, 0, 0, 6),
        )
        self.assertEqual((same["changed_groups"], same["unchanged_groups"]), (0, 3))
        different = compare_alerts(
            self.store, self.correlated, recipe("left"), recipe("right"), 0
        )
        self.assertEqual((different["samples"], different["omitted_samples"]), ([], 3))
        empty = self.pipeline([])
        result = compare_alerts(self.store, empty, recipe("left"), recipe("right"))
        self.assertEqual(
            (
                result["group_count"],
                result["changed_groups"],
                result["unchanged_alerts"],
            ),
            (0, 0, 0),
        )

    def test_same_rule_id_changed_threshold_is_not_treated_as_unchanged(self):
        altered = recipe("left").as_dict()
        altered["rules"][0]["min_count"] = 2
        report = compare_alerts(
            self.store, self.correlated, recipe("left"), parse_alert_config(altered)
        )
        self.assertEqual(
            (
                report["added_alerts"],
                report["removed_alerts"],
                report["changed_alerts"],
                report["unchanged_alerts"],
            ),
            (0, 1, 1, 4),
        )
        self.assertEqual(
            report["samples"][0],
            {"line": 1, "added": [], "removed": [], "changed": ["shared"]},
        )
        self.assertEqual(
            report["samples"][1],
            {"line": 3, "added": [], "removed": ["shared"], "changed": []},
        )

    def test_invalid_parameters_lineage_limits_and_corrupt_artifacts(self):
        header = self.store.get(self.correlated, "correlated")
        with self.assertRaises(InvalidArtifact):
            compare_alerts(
                self.store, header.parent_id, recipe("left"), recipe("right")
            )
        with self.assertRaises(AlertServiceError):
            compare_alerts(self.store, self.correlated, {}, recipe("right"))
        for limit in (-1, 1001, True, 1.5):
            with self.subTest(limit=limit), self.assertRaises(AlertServiceError):
                compare_alerts(
                    self.store, self.correlated, recipe("left"), recipe("right"), limit
                )
        for name, value in (
            ("MAX_GROUPS", 2),
            ("MAX_INPUT_ROWS", 4),
            ("MAX_SAMPLE_BYTES", 2),
        ):
            with (
                self.subTest(name=name),
                patch("signaltrail.alerts.compare." + name, value),
                self.assertRaisesRegex(AlertServiceError, "budget"),
            ):
                compare_alerts(
                    self.store, self.correlated, recipe("left"), recipe("right")
                )
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value=? WHERE artifact_id=? AND position=0",
                ('{"bad":true}', self.correlated),
            )
        with self.assertRaises(ArtifactCorrupt):
            compare_alerts(self.store, self.correlated, recipe("left"), recipe("right"))

    def test_hash_valid_forged_group_is_rejected_by_semantic_replay(self):
        header = self.store.get(self.correlated, "correlated")
        rows = list(self.store.iterate(self.correlated, "correlated"))
        rows[0][1]["entity"] = "forged"
        forged = self.store.store("correlated", header.parent_id, header.metadata, rows)
        self.store.verify(forged, "correlated")
        before = self.store.list_artifacts()
        with self.assertRaises(CorrelationServiceError):
            compare_alerts(self.store, forged, recipe("left"), recipe("right"))
        self.assertEqual(self.store.list_artifacts(), before)

    def test_exception_closes_snapshot_and_has_no_write_side_effects(self):
        before = self.store.list_artifacts()
        with patch(
            "signaltrail.alerts.compare.AlertEngine.evaluate",
            side_effect=RuntimeError("failure"),
        ), self.assertRaisesRegex(RuntimeError, "failure"):
            compare_alerts(
                self.store, self.correlated, recipe("left"), recipe("right")
            )
        self.assertEqual(self.store.list_artifacts(), before)
        self.store.store_raw([], {"source_sha256": "1" * 64, "source_size": 0})

    def test_semantic_replay_and_both_evaluators_share_snapshot(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        original = AlertEngine.evaluate
        changed = False

        def race(engine, group):
            nonlocal changed
            if not changed:
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value=? WHERE artifact_id=? AND position=1",
                        ('{"changed":true}', self.correlated),
                    )
                changed = True
            return original(engine, group)

        with patch.object(AlertEngine, "evaluate", race):
            report = compare_alerts(
                self.store, self.correlated, recipe("left"), recipe("right")
            )
        self.assertTrue(changed)
        self.assertEqual(
            (report["changed_groups"], report["left"]["alert_count"]), (3, 6)
        )
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.correlated, "correlated")

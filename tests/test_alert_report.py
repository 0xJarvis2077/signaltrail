"""Real lineage, privacy, resource and concurrency checks for alert reports."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts.config import parse_alert_config
from signaltrail.alerts.report import alert_preview, alert_report
from signaltrail.alerts.service import AlertServiceError, evaluate_alerts
from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.service import CorrelationServiceError, correlate
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.service import validate
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)
from signaltrail.storage.catalog import Limits
from signaltrail.storage.encoding import json_bytes

SOURCE = {"source_sha256": "e" * 64, "source_size": 11}
NORMALIZE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": "/message",
    "severity_map": {"info": "info", "error": "error"},
    "on_error": "quarantine",
}
QUALITY = {
    "version": 1,
    "rules": [{"id": "host-required", "op": "required", "field": "entity"}],
}
ALERTS = {
    "version": 1,
    "rules": [
        {"id": "info-rule", "severity": "info", "min_count": 1, "level": "warning"},
        {"id": "error-rule", "severity": "error", "min_count": 1, "level": "critical"},
        {"id": "double-info", "severity": "info", "min_count": 2, "level": "critical"},
    ],
}


class AlertReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "workspace.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.config = parse_alert_config(ALERTS)

    def chain(self, rows):
        raw = self.store.store_raw(rows, SOURCE)
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        validated = validate(self.store, normalized, parse_quality_config(QUALITY))
        correlated = correlate(
            self.store,
            validated,
            parse_correlation_config({"version": 1, "window_seconds": 60}),
        )
        return raw, normalized, validated, correlated

    def example(self):
        return self.chain(
            [
                (
                    2,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "info",
                        "host": "private-host",
                        "message": "private-message",
                    },
                ),
                (
                    4,
                    {
                        "time": "2026-01-01T00:00:30Z",
                        "level": "error",
                        "host": "private-host",
                        "message": "private-message",
                    },
                ),
                (
                    7,
                    {
                        "time": "2026-01-01T00:01:30Z",
                        "level": "info",
                        "host": "private-other",
                        "message": "private-message",
                    },
                ),
                (
                    9,
                    {
                        "time": "2026-01-01T00:02:00Z",
                        "level": "info",
                        "host": "",
                        "message": "private-message",
                    },
                ),
            ]
        )

    def test_preview_and_report_agree_and_keep_values_private(self):
        _, _, _, correlated = self.example()
        before_ids = [item.id for item in self.store.list_artifacts()]
        before_changes = self.store._connection.total_changes
        preview = alert_preview(self.store, correlated, self.config, 1)
        self.assertEqual([item.id for item in self.store.list_artifacts()], before_ids)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        self.assertEqual(
            (
                preview["group_count"],
                preview["alert_count"],
                preview["groups_with_alerts"],
            ),
            (2, 3, 2),
        )
        self.assertEqual(preview["by_rule"], {"error-rule": 1, "info-rule": 2})
        self.assertEqual(preview["by_level"], {"critical": 1, "warning": 2})
        self.assertEqual(preview["samples"], [{"line": 2, "rule_id": "info-rule"}])
        self.assertEqual(preview["omitted_samples"], 2)
        zero = alert_preview(self.store, correlated, self.config, 0)
        self.assertEqual(zero["samples"], [])
        self.assertEqual(zero["omitted_samples"], 3)
        alerted = evaluate_alerts(self.store, correlated, self.config)
        before_changes = self.store._connection.total_changes
        report = alert_report(self.store, alerted, 1)
        self.assertEqual(report.pop("alerted_id"), alerted)
        self.assertEqual(report, preview)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        encoded = json.dumps(report)
        for secret in (
            "private-host",
            "private-other",
            "private-message",
            "observed",
            "threshold",
        ):
            self.assertNotIn(secret, encoded)

    def test_zero_samples_empty_and_no_alerts(self):
        for rows in (
            [],
            [
                (
                    1,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "info",
                        "host": "private",
                        "message": "x",
                    },
                )
            ],
        ):
            with self.subTest(rows=rows):
                _, _, _, correlated = self.chain(rows)
                silent = parse_alert_config(
                    {
                        "version": 1,
                        "rules": [
                            {
                                "id": "never",
                                "severity": "critical",
                                "min_count": 1,
                                "level": "info",
                            }
                        ],
                    }
                )
                result = alert_preview(self.store, correlated, silent, 0)
                self.assertEqual(result["group_count"], len(rows))
                self.assertEqual(
                    (result["alert_count"], result["groups_with_alerts"]), (0, 0)
                )
                self.assertEqual(result["samples"], [])
                alerted = evaluate_alerts(self.store, correlated, silent)
                report = alert_report(self.store, alerted, 0)
                report.pop("alerted_id")
                self.assertEqual(report, result)

    def test_invalid_limit_config_parent_and_missing_artifact_do_not_write(self):
        _, _, validated, correlated = self.example()
        alerted = evaluate_alerts(self.store, correlated, self.config)
        before = self.store._connection.total_changes
        for limit in (-1, 1001, True, 1.5):
            with self.subTest(limit=limit), self.assertRaises(AlertServiceError):
                alert_preview(self.store, correlated, self.config, limit)
            with self.subTest(report_limit=limit), self.assertRaises(AlertServiceError):
                alert_report(self.store, alerted, limit)
        with self.assertRaises(AlertServiceError):
            alert_preview(self.store, correlated, {})
        with self.assertRaises(ArtifactNotFound):
            alert_report(self.store, "f" * 64)
        with self.assertRaisesRegex(InvalidArtifact, "expected correlated"):
            alert_preview(self.store, validated, self.config)
        with self.assertRaisesRegex(InvalidArtifact, "expected alerted"):
            alert_report(self.store, correlated)
        self.assertEqual(self.store._connection.total_changes, before)

    def test_hash_consistent_forged_alerts_and_missing_rows_fail(self):
        _, _, _, correlated = self.example()
        alerted = evaluate_alerts(self.store, correlated, self.config)
        rows = list(self.store.iterate(alerted, "alerted"))
        metadata = {"alert_version": 1, "config": self.config.as_dict()}
        forged_rows = deepcopy(rows)
        forged_rows[0][1]["alerts"][0]["observed"] = True
        forged = self.store.store("alerted", correlated, metadata, forged_rows)
        self.store.verify(forged, "alerted")
        with self.assertRaisesRegex(AlertServiceError, "do not match"):
            alert_report(self.store, forged)
        missing = self.store.store("alerted", correlated, metadata, rows[:1])
        with self.assertRaisesRegex(AlertServiceError, "do not match"):
            alert_report(self.store, missing)

    def test_forged_correlated_parent_and_unknown_version_fail(self):
        _, _, validated, correlated = self.example()
        groups = deepcopy(list(self.store.iterate(correlated, "correlated")))
        groups[0][1]["entity"] = "forged"
        forged = self.store.store(
            "correlated",
            validated,
            {"correlation_version": 1, "config": {"version": 1, "window_seconds": 60}},
            groups,
        )
        with self.assertRaises(CorrelationServiceError):
            alert_preview(self.store, forged, self.config)
        newer = self.store.store(
            "alerted",
            correlated,
            {"alert_version": 2, "config": self.config.as_dict()},
            [],
        )
        with self.assertRaises(AlertServiceError):
            alert_report(self.store, newer)

    def test_tampered_alerted_artifact_fails_report(self):
        _, _, _, correlated = self.example()
        alerted = evaluate_alerts(self.store, correlated, self.config)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (alerted,)
            )
        with self.assertRaises(ArtifactCorrupt):
            alert_report(self.store, alerted)

    def test_preview_tests_real_storage_output_budget(self):
        _, _, _, correlated = self.example()
        rules = [
            {
                "id": f"info-{number}",
                "severity": "info",
                "min_count": 1,
                "level": "warning",
            }
            for number in range(20)
        ]
        many = parse_alert_config({"version": 1, "rules": rules})
        max_input_row = max(
            len(json_bytes(value))
            for artifact in self.store.list_artifacts()
            for _, value in self.store.iterate(artifact.id)
        )
        self.store.limits = Limits(row_bytes=max_input_row)
        before = self.store._connection.total_changes
        with self.assertRaisesRegex(InvalidArtifact, "record exceeds"):
            alert_preview(self.store, correlated, many)
        with self.assertRaisesRegex(InvalidArtifact, "record exceeds"):
            evaluate_alerts(self.store, correlated, many)
        self.assertEqual(self.store._connection.total_changes, before)

    def test_preview_enforces_metadata_and_total_output_byte_budgets(self):
        _, _, _, correlated = self.example()
        rules = [
            {
                "id": f"info-{number}",
                "severity": "info",
                "min_count": 1,
                "level": "warning",
            }
            for number in range(32)
        ]
        many = parse_alert_config({"version": 1, "rules": rules})
        artifacts = self.store.list_artifacts()
        existing_metadata = max(
            len(json_bytes(artifact.metadata)) for artifact in artifacts
        )
        existing_total = max(artifact.byte_count for artifact in artifacts)
        original_limits = self.store.limits
        self.addCleanup(setattr, self.store, "limits", original_limits)
        before = self.store._connection.total_changes
        for limits, message in (
            (Limits(metadata_bytes=existing_metadata), "metadata exceeds"),
            (Limits(total_bytes=existing_total), "artifact exceeds total byte"),
        ):
            with self.subTest(message=message):
                self.store.limits = limits
                with self.assertRaisesRegex(InvalidArtifact, message):
                    alert_preview(self.store, correlated, many)
                with self.assertRaisesRegex(InvalidArtifact, message):
                    evaluate_alerts(self.store, correlated, many)
        self.assertEqual(self.store._connection.total_changes, before)

    def test_temporary_preview_storage_is_removed_on_failure(self):
        _, _, _, correlated = self.example()
        created = []
        original = tempfile.TemporaryDirectory

        def capture(*args, **kwargs):
            directory = original(*args, **kwargs)
            created.append(Path(directory.name))
            return directory

        before = self.store._connection.total_changes
        with (
            patch("signaltrail.alerts.report.tempfile.TemporaryDirectory", capture),
            patch(
                "signaltrail.alerts.report.AlertEngine.evaluate",
                side_effect=RuntimeError("test failure"),
            ),
            self.assertRaisesRegex(RuntimeError, "test failure"),
        ):
            alert_preview(self.store, correlated, self.config)
        self.assertGreaterEqual(len(created), 1)
        self.assertTrue(all(not path.exists() for path in created))
        self.assertEqual(self.store._connection.total_changes, before)

    def test_report_and_replay_use_same_wal_snapshot(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        _, _, _, correlated = self.example()
        alerted = evaluate_alerts(self.store, correlated, self.config)
        original = self.store.verify
        changed = False

        def change_after_verify(artifact_id, expected_kind=None):
            nonlocal changed
            result = original(artifact_id, expected_kind)
            if artifact_id == alerted and not changed:
                changed = True
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value='{}' WHERE artifact_id=?", (alerted,)
                    )
            return result

        with patch.object(self.store, "verify", side_effect=change_after_verify):
            report = alert_report(self.store, alerted)
        self.assertEqual(report["alert_count"], 3)
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(alerted)


if __name__ == "__main__":
    unittest.main()

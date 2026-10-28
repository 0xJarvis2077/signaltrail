"""Real artifact tests for correlation preview and semantic reports."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.report import correlation_preview, correlation_report
from signaltrail.correlation.service import CorrelationServiceError, correlate
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.service import QualityServiceError, validate
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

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
    "rules": [{"id": "required_host", "op": "required", "field": "entity"}],
}


class CorrelationReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "catalog.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.config = parse_correlation_config({"version": 1, "window_seconds": 60})
        self.quality = parse_quality_config(QUALITY)

    def chain(self, rows):
        raw = self.store.store_raw(rows, SOURCE)
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        validated = validate(self.store, normalized, self.quality)
        return raw, normalized, validated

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
                    5,
                    {
                        "time": "2026-01-01T00:00:30Z",
                        "level": "info",
                        "host": "private-host",
                        "message": "private-message",
                    },
                ),
                (
                    7,
                    {
                        "time": "2026-01-01T00:01:30Z",
                        "level": "error",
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

    def test_preview_and_report_agree_with_complete_value_free_counts(self):
        _, _, validated = self.example()
        before_ids = [entry.id for entry in self.store.list_artifacts()]
        before_changes = self.store._connection.total_changes
        preview = correlation_preview(
            self.store, validated, self.config, sample_limit=1
        )
        self.assertEqual(
            [entry.id for entry in self.store.list_artifacts()], before_ids
        )
        self.assertEqual(self.store._connection.total_changes, before_changes)
        self.assertEqual(preview["input_events"], 4)
        self.assertEqual(preview["accepted_events"], 3)
        self.assertEqual(preview["quarantined_events"], 1)
        self.assertEqual(preview["output_events"], 3)
        self.assertEqual(preview["group_count"], 2)
        self.assertEqual(preview["window_count"], 2)
        self.assertEqual(preview["severity_counts"], {"error": 1, "info": 2})
        self.assertEqual(preview["sample_lines"], [2])
        self.assertEqual(preview["omitted_samples"], 1)
        correlated = correlate(self.store, validated, self.config)
        before_ids = [entry.id for entry in self.store.list_artifacts()]
        before_changes = self.store._connection.total_changes
        result = correlation_report(self.store, correlated, sample_limit=1)
        self.assertEqual(result.pop("correlated_id"), correlated)
        self.assertEqual(result, preview)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        self.assertEqual(
            [entry.id for entry in self.store.list_artifacts()], before_ids
        )
        for secret in ("private-host", "private-other", "private-message"):
            self.assertNotIn(secret, json.dumps(preview))

    def test_distinct_entities_in_same_window_count_one_window(self):
        rows = [
            (
                1,
                {
                    "time": "2026-01-01T00:00:00Z",
                    "level": "info",
                    "host": "a",
                    "message": "a",
                },
            ),
            (
                2,
                {
                    "time": "2026-01-01T00:00:01Z",
                    "level": "info",
                    "host": "b",
                    "message": "b",
                },
            ),
        ]
        _, _, validated = self.chain(rows)
        report = correlation_preview(self.store, validated, self.config, 0)
        self.assertEqual((report["group_count"], report["window_count"]), (2, 1))
        self.assertEqual(report["sample_lines"], [])
        self.assertEqual(report["omitted_samples"], 2)

    def test_empty_and_quarantined_only_inputs(self):
        for rows, quarantined in (
            ([], 0),
            (
                [
                    (
                        2,
                        {
                            "time": "2026-01-01T00:00:00Z",
                            "level": "info",
                            "host": "",
                            "message": "x",
                        },
                    )
                ],
                1,
            ),
        ):
            with self.subTest(rows=rows):
                _, _, validated = self.chain(rows)
                preview = correlation_preview(self.store, validated, self.config)
                self.assertEqual(preview["input_events"], len(rows))
                self.assertEqual(preview["quarantined_events"], quarantined)
                self.assertEqual(preview["group_count"], 0)
                self.assertEqual(preview["window_count"], 0)
                self.assertEqual(preview["severity_counts"], {})
                correlated = correlate(self.store, validated, self.config)
                report = correlation_report(self.store, correlated)
                report.pop("correlated_id")
                self.assertEqual(report, preview)

    def test_invalid_limits_and_config_fail_without_publishing(self):
        _, _, validated = self.example()
        correlated = correlate(self.store, validated, self.config)
        before = self.store._connection.total_changes
        for limit in (-1, 1001, True, 1.5):
            with self.subTest(limit=limit), self.assertRaises(CorrelationServiceError):
                correlation_preview(self.store, validated, self.config, limit)
            with (
                self.subTest(report_limit=limit),
                self.assertRaises(CorrelationServiceError),
            ):
                correlation_report(self.store, correlated, limit)
        with self.assertRaises(CorrelationServiceError):
            correlation_preview(self.store, validated, {})
        self.assertEqual(self.store._connection.total_changes, before)

    def test_missing_wrong_kind_and_tampered_artifacts_fail(self):
        with self.assertRaises(ArtifactNotFound):
            correlation_report(self.store, "f" * 64)
        raw, normalized, validated = self.example()
        with self.assertRaisesRegex(InvalidArtifact, "expected validated"):
            correlation_preview(self.store, normalized, self.config)
        with self.assertRaisesRegex(InvalidArtifact, "expected correlated"):
            correlation_report(self.store, raw)
        correlated = correlate(self.store, validated, self.config)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (correlated,)
            )
        with self.assertRaises(ArtifactCorrupt):
            correlation_report(self.store, correlated)

    def test_hash_consistent_but_forged_groups_are_rejected(self):
        _, _, validated = self.example()
        correlated = correlate(self.store, validated, self.config)
        groups = list(self.store.iterate(correlated, "correlated"))
        modified = deepcopy(groups)
        modified[0][1]["entity"] = "forged"
        metadata = {"correlation_version": 1, "config": self.config.as_dict()}
        forged = self.store.store("correlated", validated, metadata, modified)
        self.store.verify(forged, "correlated")
        with self.assertRaisesRegex(CorrelationServiceError, "do not match"):
            correlation_report(self.store, forged)
        truncated = self.store.store("correlated", validated, metadata, groups[:1])
        with self.assertRaisesRegex(CorrelationServiceError, "do not match"):
            correlation_report(self.store, truncated)
        numeric_type_forgery = deepcopy(groups)
        numeric_type_forgery[1][1]["count"] = True
        forged_boolean = self.store.store(
            "correlated", validated, metadata, numeric_type_forgery
        )
        with self.assertRaisesRegex(CorrelationServiceError, "do not match"):
            correlation_report(self.store, forged_boolean)

    def test_invalid_quality_parent_and_version_are_rejected(self):
        raw, normalized, validated = self.example()
        wrong = self.store.store(
            "correlated",
            normalized,
            {"correlation_version": 1, "config": self.config.as_dict()},
            [],
        )
        with self.assertRaisesRegex(InvalidArtifact, "expected validated"):
            correlation_report(self.store, wrong)
        newer = self.store.store(
            "correlated",
            validated,
            {"correlation_version": 2, "config": self.config.as_dict()},
            [],
        )
        with self.assertRaises(CorrelationServiceError):
            correlation_report(self.store, newer)
        self.assertTrue(raw)

    def test_hash_consistent_forged_quality_decisions_fail_preview(self):
        _, normalized, _ = self.example()
        rows = list(self.store.iterate(normalized, "normalized"))
        forged_rows = [
            (line, {"status": "accepted", "event": event, "violations": []})
            for line, event in rows
        ]
        forged = self.store.store(
            "validated",
            normalized,
            {"quality_version": 1, "config": self.quality.as_dict()},
            forged_rows,
        )
        self.store.verify(forged, "validated")
        with self.assertRaises(QualityServiceError):
            correlation_preview(self.store, forged, self.config)

    def test_report_verification_and_replay_share_wal_snapshot(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        _, _, validated = self.example()
        correlated = correlate(self.store, validated, self.config)
        original = self.store.verify
        changed = False

        def change_after_verify(artifact_id, expected_kind=None):
            nonlocal changed
            result = original(artifact_id, expected_kind)
            if artifact_id == correlated and not changed:
                changed = True
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value='{}' WHERE artifact_id=?",
                        (correlated,),
                    )
            return result

        with patch.object(self.store, "verify", side_effect=change_after_verify):
            report = correlation_report(self.store, correlated)
        self.assertEqual(report["group_count"], 2)
        self.assertEqual(report["accepted_events"], 3)
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(correlated)


if __name__ == "__main__":
    unittest.main()

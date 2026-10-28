"""Quality preview/report counts, integrity, privacy, and snapshot isolation."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.normalize import normalize, parse_config
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.report import quality_preview, quality_report
from signaltrail.quality.service import QualityServiceError, validate
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

SOURCE = {"source_sha256": "d" * 64, "source_size": 10}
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
    "rules": [
        {"id": "host_required", "op": "required", "field": "entity"},
        {"id": "host_unique", "op": "unique", "fields": ["entity"]},
        {
            "id": "severity_allowed",
            "op": "enum",
            "field": "severity",
            "values": ["info"],
        },
    ],
}


class QualityReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "workspace.sqlite3"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.config = parse_quality_config(QUALITY)

    def normalized(self, rows):
        raw = self.store.store_raw(rows, SOURCE)
        return normalize(self.store, raw, parse_config(NORMALIZE))

    def example(self):
        return self.normalized(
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
                        "time": "2026-01-01T00:01:00Z",
                        "level": "error",
                        "host": "private-host",
                        "message": "other-private-message",
                    },
                ),
                (
                    9,
                    {
                        "time": "2026-01-01T00:02:00Z",
                        "level": "weird-private-level",
                        "host": "",
                        "message": "private-message",
                    },
                ),
            ]
        )

    def test_preview_and_report_agree_and_never_publish_or_expose_values(self):
        normalized = self.example()
        before_ids = [item.id for item in self.store.list_artifacts()]
        before_changes = self.store._connection.total_changes
        preview = quality_preview(self.store, normalized, self.config, sample_limit=1)
        self.assertEqual([item.id for item in self.store.list_artifacts()], before_ids)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        self.assertEqual(
            (preview["event_count"], preview["accepted"], preview["quarantined"]),
            (3, 1, 2),
        )
        self.assertEqual(preview["sample_lines"], [5])
        self.assertEqual(preview["omitted_samples"], 1)
        self.assertEqual(
            preview["violations"],
            [
                {
                    "rule_id": "host_required",
                    "field": "entity",
                    "code": "required",
                    "count": 1,
                },
                {
                    "rule_id": "host_unique",
                    "field": "entity",
                    "code": "duplicate",
                    "count": 1,
                },
                {
                    "rule_id": "host_unique",
                    "field": "entity",
                    "code": "incomplete_key",
                    "count": 1,
                },
                {
                    "rule_id": "normalization",
                    "field": "severity",
                    "code": "unknown_severity",
                    "count": 1,
                },
                {
                    "rule_id": "severity_allowed",
                    "field": "severity",
                    "code": "missing_value",
                    "count": 1,
                },
                {
                    "rule_id": "severity_allowed",
                    "field": "severity",
                    "code": "not_allowed",
                    "count": 1,
                },
            ],
        )
        validated = validate(self.store, normalized, self.config)
        before_ids = [item.id for item in self.store.list_artifacts()]
        before_changes = self.store._connection.total_changes
        report = quality_report(self.store, validated, sample_limit=1)
        self.assertEqual(report.pop("validated_id"), validated)
        self.assertEqual(report, preview)
        self.assertEqual([item.id for item in self.store.list_artifacts()], before_ids)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        encoded = json.dumps(report)
        for sensitive in ("private-host", "private-message", "weird-private-level"):
            self.assertNotIn(sensitive, encoded)

    def test_empty_input_and_zero_sample_limit(self):
        normalized = self.normalized([])
        preview = quality_preview(self.store, normalized, self.config, 0)
        validated = validate(self.store, normalized, self.config)
        report = quality_report(self.store, validated, 0)
        self.assertEqual(
            (preview["event_count"], preview["accepted"], preview["quarantined"]),
            (0, 0, 0),
        )
        self.assertEqual(preview["violations"], [])
        self.assertEqual(preview["sample_lines"], [])
        self.assertEqual(preview["omitted_samples"], 0)
        report.pop("validated_id")
        self.assertEqual(report, preview)

    def test_zero_samples_preserves_exact_quarantine_count(self):
        normalized = self.example()
        report = quality_preview(self.store, normalized, self.config, 0)
        self.assertEqual(report["sample_lines"], [])
        self.assertEqual(report["omitted_samples"], 2)

    def test_invalid_limits_or_config_are_rejected_before_any_write(self):
        normalized = self.normalized([])
        validated = validate(self.store, normalized, self.config)
        before = self.store._connection.total_changes
        for limit in (-1, 1001, True, 0.5):
            with self.subTest(limit=limit), self.assertRaises(QualityServiceError):
                quality_report(self.store, validated, limit)
            with (
                self.subTest(preview_limit=limit),
                self.assertRaises(QualityServiceError),
            ):
                quality_preview(self.store, normalized, self.config, limit)
        with self.assertRaises(QualityServiceError):
            quality_preview(self.store, normalized, {}, 0)
        self.assertEqual(self.store._connection.total_changes, before)

    def test_missing_wrong_kind_and_tampered_artifacts_are_rejected(self):
        with self.assertRaises(ArtifactNotFound):
            quality_report(self.store, "f" * 64)
        normalized = self.example()
        with self.assertRaisesRegex(InvalidArtifact, "expected validated"):
            quality_report(self.store, normalized)
        validated = validate(self.store, normalized, self.config)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (validated,)
            )
        with self.assertRaises(ArtifactCorrupt):
            quality_report(self.store, validated)

    def test_valid_hash_with_forged_status_or_rows_is_rejected(self):
        normalized = self.example()
        source = list(self.store.iterate(normalized, "normalized"))
        recipe = {"quality_version": 1, "config": self.config.as_dict()}
        forged_status = self.store.store(
            "validated",
            normalized,
            recipe,
            [
                (
                    source[0][0],
                    {"status": "quarantined", "event": source[0][1], "violations": []},
                )
            ],
        )
        self.store.verify(forged_status, "validated")
        with self.assertRaises(QualityServiceError):
            quality_report(self.store, forged_status)
        forged_event = self.store.store(
            "validated",
            normalized,
            recipe,
            [(2, {"status": "accepted", "event": {}, "violations": []})],
        )
        with self.assertRaises(QualityServiceError):
            quality_report(self.store, forged_event)
        truncated = self.store.store("validated", normalized, recipe, [])
        with self.assertRaises(QualityServiceError):
            quality_report(self.store, truncated)

    def test_wrong_parent_and_engine_version_are_rejected(self):
        raw = self.store.store_raw([], SOURCE)
        wrong_parent = self.store.store(
            "validated",
            raw,
            {"quality_version": 1, "config": self.config.as_dict()},
            [],
        )
        with self.assertRaisesRegex(InvalidArtifact, "expected normalized"):
            quality_report(self.store, wrong_parent)
        normalized = self.normalized([])
        newer = self.store.store(
            "validated",
            normalized,
            {"quality_version": 2, "config": self.config.as_dict()},
            [],
        )
        with self.assertRaises(QualityServiceError):
            quality_report(self.store, newer)

    def test_report_reads_verification_and_rows_from_same_snapshot(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        normalized = self.example()
        validated = validate(self.store, normalized, self.config)
        original = self.store.verify
        changed = False

        def modify_after_verified(artifact_id, expected_kind=None):
            nonlocal changed
            result = original(artifact_id, expected_kind)
            if artifact_id == validated and not changed:
                changed = True
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value='{}' WHERE artifact_id=?",
                        (validated,),
                    )
            return result

        with patch.object(self.store, "verify", side_effect=modify_after_verified):
            report = quality_report(self.store, validated)
        self.assertEqual(report["event_count"], 3)
        self.assertEqual(report["quarantined"], 2)
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(validated)


if __name__ == "__main__":
    unittest.main()

"""Canonical report generation, validation, privacy, and snapshot tests."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts.config import parse_alert_config
from signaltrail.alerts.service import evaluate_alerts
from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.service import correlate
from signaltrail.delivery.report import DeliveryReportError, make_report, parse_report
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.service import validate
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

SOURCE = {"source_sha256": "f" * 64, "source_size": 100, "format": "jsonl"}
NORMALIZE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": "/消息",
    "severity_map": {"error": "error"},
    "on_error": "quarantine",
}
QUALITY = {
    "version": 1,
    "rules": [{"id": "host-required", "op": "required", "field": "entity"}],
}
ALERTS = {
    "version": 1,
    "rules": [
        {"id": "error-spike", "severity": "error", "min_count": 1, "level": "critical"}
    ],
}


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


class DeliveryReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "workspace.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)

    def chain(self, rows):
        raw = self.store.store_raw(rows, SOURCE)
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        validated = validate(self.store, normalized, parse_quality_config(QUALITY))
        correlated = correlate(
            self.store,
            validated,
            parse_correlation_config({"version": 1, "window_seconds": 60}),
        )
        alerted = evaluate_alerts(self.store, correlated, parse_alert_config(ALERTS))
        return raw, normalized, validated, correlated, alerted

    def example(self):
        return self.chain(
            [
                (
                    1,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "error",
                        "host": "private-host",
                        "消息": "private-message",
                    },
                ),
                (
                    5,
                    {
                        "time": "2026-01-01T00:00:30Z",
                        "level": "error",
                        "host": "private-host",
                        "消息": "private-message",
                    },
                ),
            ]
        )

    def test_canonical_report_has_complete_lineage_and_value_free_summary(self):
        ids = self.example()
        before_ids = [item.id for item in self.store.list_artifacts()]
        before_changes = self.store._connection.total_changes
        encoded = make_report(self.store, ids[-1])
        report = parse_report(encoded)
        self.assertEqual(encoded, canonical(report))
        self.assertIn("消息".encode(), encoded)
        self.assertEqual(report["root_artifact"], ids[-1])
        self.assertEqual([item["id"] for item in report["lineage"]], list(ids))
        self.assertEqual(
            [item["kind"] for item in report["lineage"]],
            ["raw", "normalized", "validated", "correlated", "alerted"],
        )
        self.assertEqual(
            [item["parent_id"] for item in report["lineage"]], [None, *ids[:-1]]
        )
        self.assertEqual(report["lineage"][0]["metadata"], SOURCE)
        self.assertEqual(
            report["lineage"][1]["metadata"]["config"],
            parse_config(NORMALIZE).as_dict(),
        )
        self.assertEqual(report["lineage"][-1]["metadata"]["config"], ALERTS)
        self.assertEqual(
            (report["alerts"]["group_count"], report["alerts"]["alert_count"]), (1, 1)
        )
        self.assertEqual(report["alerts"]["samples"], [])
        self.assertEqual(report["alerts"]["omitted_samples"], 1)
        self.assertNotIn(b"private-host", encoded)
        self.assertNotIn(b"private-message", encoded)
        self.assertEqual([item.id for item in self.store.list_artifacts()], before_ids)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        self.assertEqual(make_report(self.store, ids[-1]), encoded)
        with Storage(self.path) as reopened:
            self.assertEqual(make_report(reopened, ids[-1]), encoded)

    def test_empty_lineage_remains_a_valid_zero_alert_report(self):
        ids = self.chain([])
        report = parse_report(make_report(self.store, ids[-1]))
        self.assertEqual(report["alerts"]["group_count"], 0)
        self.assertEqual(report["alerts"]["alert_count"], 0)
        self.assertEqual(report["alerts"]["by_rule"], {})

    def test_missing_wrong_kind_and_tampering_are_rejected(self):
        with self.assertRaises(ArtifactNotFound):
            make_report(self.store, "a" * 64)
        ids = self.example()
        with self.assertRaisesRegex(InvalidArtifact, "expected alerted"):
            make_report(self.store, ids[-2])
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (ids[-1],)
            )
        with self.assertRaises(ArtifactCorrupt):
            make_report(self.store, ids[-1])

    def test_hash_valid_semantically_forged_alerts_are_rejected(self):
        ids = self.example()
        rows = deepcopy(list(self.store.iterate(ids[-1], "alerted")))
        rows[0][1]["alerts"][0]["observed"] = True
        forged = self.store.store(
            "alerted", ids[-2], {"alert_version": 1, "config": ALERTS}, rows
        )
        self.store.verify(forged, "alerted")
        with self.assertRaisesRegex(ValueError, "do not match"):
            make_report(self.store, forged)

    def test_parse_rejects_duplicate_noncanonical_invalid_utf8_and_nonfinite(self):
        malformed = [
            b'{"report_version":1,"report_version":1}',
            b'{ "report_version":1}',
            b"\xff",
            b'{"n":NaN}',
            b"[]",
            b'{"x":"\\ud800"}',
        ]
        for data in malformed:
            with self.subTest(data=data), self.assertRaises(DeliveryReportError):
                parse_report(data)
        with self.assertRaises(DeliveryReportError):
            parse_report("{}")

    def test_parse_rejects_forged_structure_counts_and_digest(self):
        ids = self.example()
        valid = parse_report(make_report(self.store, ids[-1]))
        variants = []
        wrong = deepcopy(valid)
        wrong["lineage"][2]["parent_id"] = None
        variants.append(wrong)
        wrong = deepcopy(valid)
        wrong["lineage"][0]["kind"] = "normalized"
        variants.append(wrong)
        wrong = deepcopy(valid)
        wrong["root_artifact"] = "a" * 64
        variants.append(wrong)
        wrong = deepcopy(valid)
        wrong["alerts"]["alert_count"] = True
        variants.append(wrong)
        wrong = deepcopy(valid)
        wrong["alerts"]["by_level"]["critical"] = 2
        variants.append(wrong)
        wrong = deepcopy(valid)
        wrong["alerts"]["config_sha256"] = "0" * 64
        variants.append(wrong)
        wrong = deepcopy(valid)
        wrong["alerts"]["samples"] = [{"line": 1}]
        variants.append(wrong)
        for variant in variants:
            with self.subTest(variant=variant), self.assertRaises(DeliveryReportError):
                parse_report(canonical(variant))

    def test_byte_limit_applies_before_decode_and_during_generation(self):
        ids = self.example()
        encoded = make_report(self.store, ids[-1])
        with patch("signaltrail.delivery.report.MAX_REPORT_BYTES", len(encoded) - 1):
            with self.assertRaisesRegex(DeliveryReportError, "byte limit"):
                make_report(self.store, ids[-1])
            with self.assertRaisesRegex(DeliveryReportError, "byte limit"):
                parse_report(encoded)

    def test_generation_uses_one_snapshot_even_if_concurrent_writer_changes_input(self):
        self.store._connection.execute("PRAGMA journal_mode=WAL")
        ids = self.example()
        expected = make_report(self.store, ids[-1])
        from signaltrail.delivery import report as report_module

        original = report_module.alert_report
        changed = False

        def mutate_after_review(store, artifact_id, sample_limit=20):
            nonlocal changed
            result = original(store, artifact_id, sample_limit)
            if not changed:
                changed = True
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value='{}' WHERE artifact_id=?",
                        (artifact_id,),
                    )
            return result

        with patch(
            "signaltrail.delivery.report.alert_report", side_effect=mutate_after_review
        ):
            actual = make_report(self.store, ids[-1])
        self.assertEqual(actual, expected)
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(ids[-1])


if __name__ == "__main__":
    unittest.main()

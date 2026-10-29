"""Value-free summaries of independently verified delivery snapshots."""

import hashlib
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
from signaltrail.bundle_compare.summary import SummaryError, summarize
from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.service import correlate
from signaltrail.delivery.report import make_report, parse_report
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.service import validate
from signaltrail.storage import Storage
from signaltrail.storage.catalog import Limits
from signaltrail.storage.encoding import json_bytes

NORMALIZE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": "/message",
    "severity_map": {"bad": "error"},
    "on_error": "quarantine",
}
QUALITY = {
    "version": 1,
    "rules": [{"id": "host-required", "op": "required", "field": "entity"}],
}
ALERTS = {
    "version": 1,
    "rules": [
        {"id": "spike", "severity": "error", "min_count": 1, "level": "critical"}
    ],
}


class BundleSummaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "catalog.sqlite3"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)

    def chain(self, rows):
        raw = self.store.store_raw(rows, {"source_sha256": "e" * 64, "source_size": 30})
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        validated = validate(self.store, normalized, parse_quality_config(QUALITY))
        correlated = correlate(
            self.store,
            validated,
            parse_correlation_config({"version": 1, "window_seconds": 60}),
        )
        alerted = evaluate_alerts(self.store, correlated, parse_alert_config(ALERTS))
        return (raw, normalized, validated, correlated, alerted), parse_report(
            make_report(self.store, alerted)
        )

    def test_counts_identity_hashes_and_private_values(self):
        rows = [
            (
                1,
                {
                    "time": "2026-01-01T00:00:00Z",
                    "level": "bad",
                    "host": "secret-host",
                    "message": "secret-message",
                },
            ),
            (
                2,
                {
                    "time": "2026-01-01T00:00:10Z",
                    "level": "bad",
                    "message": "secret-message",
                },
            ),
        ]
        ids, report = self.chain(rows)
        result = summarize("d" * 64, ids[-1], report, self.path)
        self.assertEqual(result["bundle_sha256"], "d" * 64)
        self.assertEqual(result["root_artifact"], ids[-1])
        self.assertEqual(
            result["rule_sha256"]["validated"]["host-required"],
            hashlib.sha256(json_bytes(QUALITY["rules"][0])).hexdigest(),
        )
        self.assertEqual(
            result["rule_sha256"]["alerted"]["spike"],
            hashlib.sha256(json_bytes(ALERTS["rules"][0])).hexdigest(),
        )
        self.assertEqual([x["id"] for x in result["lineage"].values()], list(ids))
        self.assertIsNone(result["lineage"]["raw"]["config_sha256"])
        for item in report["lineage"][1:]:
            self.assertEqual(
                result["lineage"][item["kind"]]["config_sha256"],
                hashlib.sha256(json_bytes(item["metadata"]["config"])).hexdigest(),
            )
        metrics = result["metrics"]
        self.assertEqual(metrics["raw"], {"records": 2})
        self.assertEqual(
            metrics["normalized"],
            {
                "records": 2,
                "with_issues": 1,
                "issue_counts": {"entity": {"missing": 1}},
            },
        )
        self.assertEqual(
            metrics["validated"],
            {
                "records": 2,
                "accepted": 1,
                "quarantined": 1,
                "violation_counts": {
                    "host-required": {"required": 1},
                    "normalization": {"missing": 1},
                },
            },
        )
        self.assertEqual(
            metrics["correlated"],
            {"groups": 1, "events": 1, "severity_counts": {"error": 1}},
        )
        self.assertEqual(
            metrics["alerted"],
            {
                "groups": 1,
                "alert_count": 1,
                "groups_with_alerts": 1,
                "by_rule": {"spike": 1},
                "by_level": {"critical": 1},
            },
        )
        encoded = json.dumps(result, ensure_ascii=False)
        for secret in (
            "secret-host",
            "secret-message",
            "/host",
            "/message",
            "source_line",
        ):
            self.assertNotIn(secret, encoded)

    def test_empty_chain(self):
        ids, report = self.chain([])
        metrics = summarize("a" * 64, ids[-1], report, self.path)["metrics"]
        self.assertEqual(metrics["raw"]["records"], 0)
        self.assertEqual(metrics["normalized"]["issue_counts"], {})
        self.assertEqual(metrics["validated"]["violation_counts"], {})
        self.assertEqual(metrics["correlated"]["severity_counts"], {})
        self.assertEqual(metrics["alerted"]["by_rule"], {})

    def test_rejects_wrong_identity_broken_lineage_and_report_counts(self):
        ids, report = self.chain([])
        for digest, root in (("bad", ids[-1]), ("a" * 64, "b" * 64)):
            with (
                self.subTest(digest=digest, root=root),
                self.assertRaises(SummaryError),
            ):
                summarize(digest, root, report, self.path)
        for mutator in (
            lambda r: r["lineage"][2].update(parent_id=None),
            lambda r: r["lineage"][0].update(record_count=1),
            lambda r: r["alerts"].update(alert_count=True),
        ):
            forged = deepcopy(report)
            mutator(forged)
            with self.assertRaises(SummaryError):
                summarize("a" * 64, ids[-1], forged, self.path)

    def test_rejects_changed_records_and_preserves_catalog(self):
        ids, report = self.chain(
            [
                (
                    1,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "bad",
                        "host": "x",
                        "message": "y",
                    },
                )
            ]
        )
        before = self.path.read_bytes()
        summarize("a" * 64, ids[-1], report, self.path)
        self.assertEqual(self.path.read_bytes(), before)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (ids[1],)
            )
        with self.assertRaises(SummaryError):
            summarize("a" * 64, ids[-1], report, self.path)

    def test_rejects_hash_valid_but_malformed_alert_value(self):
        ids, report = self.chain(
            [
                (
                    1,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "bad",
                        "host": "x",
                        "message": "y",
                    },
                )
            ]
        )
        rows = list(self.store.iterate(ids[-1], "alerted"))
        rows[0][1]["alerts"][0]["observed"] = True
        forged_id = self.store.store(
            "alerted", ids[-2], report["lineage"][-1]["metadata"], rows
        )
        forged = deepcopy(report)
        forged["root_artifact"] = forged_id
        forged["lineage"][-1]["id"] = forged_id
        forged["lineage"][-1]["byte_count"] = self.store.get(forged_id).byte_count
        forged["alerts"]["alerted_id"] = forged_id
        with self.assertRaises(SummaryError):
            summarize("a" * 64, forged_id, forged, self.path)

    def test_row_and_total_limits_are_enforced(self):
        ids, report = self.chain(
            [
                (
                    1,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "bad",
                        "host": "x",
                        "message": "y",
                    },
                )
            ]
        )
        for limits in (Limits(row_bytes=2), Limits(total_bytes=2)):
            with (
                patch("signaltrail.bundle_compare.summary._LIMITS", limits),
                self.assertRaises(SummaryError),
            ):
                summarize("a" * 64, ids[-1], report, self.path)


if __name__ == "__main__":
    unittest.main()

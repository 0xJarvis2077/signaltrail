"""Caller-ordered comparison of verified bundle sequences."""

import hashlib
import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts import evaluate_alerts, parse_alert_config
from signaltrail.bundle_compare.series import compare_series
from signaltrail.correlation import correlate, parse_correlation_config
from signaltrail.delivery import export_bundle
from signaltrail.delivery.verified import open_verified_bundle
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import Storage


class SeriesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "source.sqlite"
        self.store = Storage(self.database)
        self.addCleanup(self.store.close)
        raw = self.store.store_raw(
            [(1, {"time": "2026-01-01T00:00:00Z", "level": "error", "host": "private-host"})],
            {"source_sha256": "a" * 64, "source_size": 42},
        )
        normalized = normalize(self.store, raw, parse_config({
            "version": 1, "timestamp": "/time", "severity": "/level", "entity": "/host",
            "message": None, "severity_map": {"error": "error"}, "on_error": "fail",
        }))
        validated = validate(self.store, normalized, parse_quality_config({
            "version": 1, "rules": [{"id": "host", "op": "required", "field": "entity"}],
        }))
        correlated = correlate(self.store, validated, parse_correlation_config({"version": 1, "window_seconds": 60}))
        self.paths = []
        for i, threshold in enumerate((1, 2, 3)):
            alerted = evaluate_alerts(self.store, correlated, parse_alert_config({
                "version": 1, "rules": [{"id": "spike", "severity": "error", "min_count": threshold, "level": "warning"}],
            }))
            path = self.root / f"bundle-{i}.zip"
            export_bundle(self.store, alerted, path)
            self.paths.append(path)
        self.digests = [hashlib.sha256(path.read_bytes()).hexdigest() for path in self.paths]

    def test_order_pins_adjacent_pairs_and_privacy(self):
        paths = [self.paths[2], self.paths[0], self.paths[1]]
        pins = [self.digests[2], self.digests[0], self.digests[1]]
        result = compare_series(paths, pins)
        self.assertEqual([item["bundle_sha256"] for item in result["bundles"]], pins)
        self.assertEqual(len(result["comparisons"]), 2)
        for index, pair in enumerate(result["comparisons"]):
            self.assertEqual(pair["left"], result["bundles"][index])
            self.assertEqual(pair["right"], result["bundles"][index + 1])
            self.assertTrue(pair["same_raw"])
            self.assertEqual(pair["config_changes"]["alerted"], "changed")
            self.assertEqual(pair["rule_changes"]["alerted"]["spike"], "changed_definition")
            self.assertNotEqual(pair["left"]["rule_sha256"]["alerted"]["spike"],
                                pair["right"]["rule_sha256"]["alerted"]["spike"])
        self.assertIn("caller_ordered", result["interpretation"])
        self.assertIn("do_not_establish_population_or_time_period", result["interpretation"])
        encoded = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("private-host", encoded)
        self.assertNotIn("/host", encoded)
        self.assertNotIn(str(self.root), encoded)
        self.assertEqual(result, compare_series(paths, pins))
        self.assertEqual(result, compare_series(paths))

    def test_identical_bundles_are_allowed_without_claiming_time_order(self):
        result = compare_series([self.paths[0], self.paths[0]])
        self.assertTrue(result["comparisons"][0]["same_raw"])
        self.assertEqual(result["comparisons"][0]["deltas"]["raw"]["records"], 0)

    def test_empty_artifacts_and_maximum_length(self):
        raw = self.store.store_raw([], {"source_sha256": "f" * 64, "source_size": 0})
        normalized = normalize(self.store, raw, parse_config({
            "version": 1, "timestamp": "/time", "severity": "/level", "entity": "/host",
            "message": None, "severity_map": {"error": "error"}, "on_error": "fail",
        }))
        validated = validate(self.store, normalized, parse_quality_config({
            "version": 1, "rules": [{"id": "host", "op": "required", "field": "entity"}],
        }))
        correlated = correlate(self.store, validated, parse_correlation_config({"version": 1, "window_seconds": 60}))
        alerted = evaluate_alerts(self.store, correlated, parse_alert_config({
            "version": 1, "rules": [{"id": "spike", "severity": "error", "min_count": 1, "level": "warning"}],
        }))
        empty = self.root / "empty.zip"
        export_bundle(self.store, alerted, empty)
        result = compare_series([empty] * 16)
        self.assertEqual(len(result["bundles"]), 16)
        self.assertEqual(len(result["comparisons"]), 15)
        self.assertEqual(result["bundles"][0]["metrics"]["raw"]["records"], 0)

    def test_invalid_arguments_rejected_before_any_bundle_is_opened(self):
        cases = [([], None), ([self.paths[0]], None), (self.paths * 6, None),
                 ("not-a-path-sequence", None), ([True, self.paths[0]], None),
                 (self.paths, []), (self.paths, self.digests[:2]),
                 (self.paths, [self.digests[0], None, self.digests[2]]),
                 (self.paths, [self.digests[0], True, self.digests[2]]),
                 (self.paths, [self.digests[0], "F" * 64, self.digests[2]]),
                 (self.paths, "a" * 64)]
        with patch("signaltrail.bundle_compare.series.open_verified_bundle") as opening:
            for paths, pins in cases:
                with self.subTest(paths=paths, pins=pins), self.assertRaises(ValueError):
                    compare_series(paths, pins)
            opening.assert_not_called()

    def test_wrong_pin_and_corrupted_bundle_fail(self):
        with self.assertRaises(ValueError):
            compare_series(self.paths[:2], [self.digests[0], "0" * 64])
        broken = self.root / "broken.zip"
        broken.write_bytes(self.paths[1].read_bytes()[:-1])
        with self.assertRaises(ValueError):
            compare_series([self.paths[0], broken])

    def test_snapshot_closed_before_next_and_on_failure(self):
        seen = []
        @contextmanager
        def track(path, expected=None):
            if seen:
                self.assertFalse(seen[-1].exists())
            with open_verified_bundle(path, expected) as item:
                seen.append(item.catalog)
                self.assertTrue(item.catalog.exists())
                yield item
            self.assertFalse(seen[-1].exists())

        with patch("signaltrail.bundle_compare.series.open_verified_bundle", side_effect=track):
            compare_series(self.paths[:2])
            self.assertTrue(all(not path.exists() for path in seen))
            with patch("signaltrail.bundle_compare.series.summarize", side_effect=ValueError("failed")):
                with self.assertRaisesRegex(ValueError, "failed"):
                    compare_series(self.paths[:2])
            self.assertTrue(all(not path.exists() for path in seen))

    def test_budget_fails_without_writing_any_result(self):
        before = {path: path.read_bytes() for path in self.paths}
        with patch("signaltrail.bundle_compare.series.MAX_SERIES_BYTES", 16):
            with self.assertRaisesRegex(ValueError, "byte limit"):
                compare_series(self.paths[:2])
        self.assertEqual(before, {path: path.read_bytes() for path in self.paths})
        self.assertEqual(sorted(path.name for path in self.root.iterdir()),
                         sorted(["bundle-0.zip", "bundle-1.zip", "bundle-2.zip", "source.sqlite"]))


if __name__ == "__main__":
    unittest.main()

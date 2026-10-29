"""Recompute complete ordered-series receipts against real delivered bundles."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from signaltrail.alerts import evaluate_alerts, parse_alert_config
from signaltrail.bundle_compare.receipt import MAX_RECEIPT_BYTES
from signaltrail.bundle_compare.series import compare_series
from signaltrail.bundle_compare.service import verify_series
from signaltrail.correlation import correlate, parse_correlation_config
from signaltrail.delivery.bundle import export_bundle
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import Storage
from tests.test_delivery_export import ALERTS, CORRELATE, NORMALIZE, QUALITY, SOURCE


class SeriesVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.source.cleanup)
        root = Path(cls.source.name)
        cls.bundle_bytes = []
        for count in (1, 2, 3):
            bundle = root / f"{count}.zip"
            rows = [
                (
                    line,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "error",
                        "host": "private-host",
                    },
                )
                for line in range(1, count + 1)
            ]
            with Storage(root / f"{count}.sqlite3") as store:
                raw = store.store_raw(rows, SOURCE)
                normalized = normalize(store, raw, parse_config(NORMALIZE))
                validated = validate(store, normalized, parse_quality_config(QUALITY))
                correlated = correlate(
                    store, validated, parse_correlation_config(CORRELATE)
                )
                alerted = evaluate_alerts(store, correlated, parse_alert_config(ALERTS))
                export_bundle(store, alerted, bundle)
            cls.bundle_bytes.append(bundle.read_bytes())
        cls.hashes = [hashlib.sha256(data).hexdigest() for data in cls.bundle_bytes]

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.paths = []
        for index, data in enumerate(self.bundle_bytes):
            path = self.root / f"{index}.zip"
            path.write_bytes(data)
            self.paths.append(path)
        self.receipt = self.root / "series.json"
        self.result = compare_series(self.paths, self.hashes)
        self.write_receipt(self.result)

    def write_receipt(self, result):
        self.receipt.write_text(json.dumps(result, indent=2), encoding="utf-8")

    def test_recomputes_ordered_receipt_without_exposing_data(self):
        before = {path: path.read_bytes() for path in [*self.paths, self.receipt]}
        expected = {"verified": True, "bundle_sha256": self.hashes}
        self.assertEqual(
            verify_series(self.paths, self.receipt, expected_sha256=self.hashes),
            expected,
        )
        self.assertEqual(verify_series(self.paths, self.receipt), expected)
        self.assertNotIn("private-host", json.dumps(expected))
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        self.assertFalse((self.root / "signaltrail.sqlite3").exists())

    def test_rejects_changed_receipt_and_changed_order(self):
        for mutate in (
            lambda value: value["comparisons"][0]["deltas"]["raw"].update(records=99),
            lambda value: value["bundles"][0].update(bundle_sha256="0" * 64),
            lambda value: value["bundles"].reverse(),
            lambda value: value.update(interpretation="invented"),
        ):
            changed = copy.deepcopy(self.result)
            mutate(changed)
            self.write_receipt(changed)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                verify_series(self.paths, self.receipt, expected_sha256=self.hashes)
        self.write_receipt(self.result)
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify_series(
                list(reversed(self.paths)),
                self.receipt,
                expected_sha256=list(reversed(self.hashes)),
            )

    def test_rejects_wrong_and_partial_pins_or_corrupt_bundle(self):
        for pins in (
            [],
            self.hashes[:2],
            [self.hashes[0], "0" * 64, self.hashes[2]],
            [self.hashes[0], None, self.hashes[2]],
        ):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                verify_series(self.paths, self.receipt, expected_sha256=pins)
        for paths in ([], self.paths[:1]):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                verify_series(paths, self.receipt)
        self.paths[1].write_bytes(self.bundle_bytes[1] + b"corrupt")
        for pins in (None, self.hashes):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                verify_series(self.paths, self.receipt, expected_sha256=pins)

    def test_rejects_bad_json_and_boolean_in_place_of_integer(self):
        changed = copy.deepcopy(self.result)
        changed["bundles"][0]["metrics"]["raw"]["records"] = True
        self.write_receipt(changed)
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify_series(self.paths, self.receipt)
        for content in (
            "",
            "null",
            "[]",
            "{}",
            '{"a":1,"a":2}',
            '{"a":1.0}',
            '{"a":NaN}',
        ):
            self.receipt.write_text(content, encoding="utf-8")
            with self.subTest(content=content), self.assertRaises(ValueError):
                verify_series(self.paths, self.receipt)

    def test_receipt_size_and_symlink_are_rejected(self):
        self.receipt.write_bytes(b" " * (MAX_RECEIPT_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "byte limit"):
            verify_series(self.paths, self.receipt)
        self.write_receipt(self.result)
        link = self.root / "receipt-link.json"
        link.symlink_to(self.receipt)
        with self.assertRaises((ValueError, OSError)):
            verify_series(self.paths, link)


if __name__ == "__main__":
    unittest.main()

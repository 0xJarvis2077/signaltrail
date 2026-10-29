"""End-to-end comparison of independent, verified delivery snapshots."""

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts import evaluate_alerts, parse_alert_config
from signaltrail.bundle_compare.service import compare_bundles, verify_comparison
from signaltrail.correlation import correlate, parse_correlation_config
from signaltrail.delivery.bundle import DeliveryError, export_bundle
from signaltrail.delivery.verify import _snapshot
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import Storage
from tests.test_delivery_export import ALERTS, CORRELATE, NORMALIZE, QUALITY, SOURCE


class BundleCompareServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.source_dir.cleanup)
        root = Path(cls.source_dir.name)
        cls.originals = []
        for count in (1, 2):
            destination = root / f"source-{count}.zip"
            with Storage(root / f"catalog-{count}.sqlite3") as store:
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
                raw = store.store_raw(rows, SOURCE)
                normal = normalize(store, raw, parse_config(NORMALIZE))
                quality = validate(store, normal, parse_quality_config(QUALITY))
                grouped = correlate(store, quality, parse_correlation_config(CORRELATE))
                alerted = evaluate_alerts(store, grouped, parse_alert_config(ALERTS))
                export_bundle(store, alerted, destination)
            cls.originals.append(destination.read_bytes())
        cls.hashes = [hashlib.sha256(data).hexdigest() for data in cls.originals]

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.left = self.root / "left.zip"
        self.right = self.root / "right.zip"
        self.left.write_bytes(self.originals[0])
        self.right.write_bytes(self.originals[1])
        self.workspace = self.root / "user-workspace.sqlite3"
        self.workspace.write_bytes(b"user workspace remains unchanged")

    def test_same_bundle_and_swapped_bundles_keep_caller_order(self):
        same = compare_bundles(
            self.left,
            self.left,
            left_sha256=self.hashes[0],
            right_sha256=self.hashes[0],
        )
        self.assertTrue(same["same_raw"])
        self.assertEqual(same["deltas"]["raw"]["records"], 0)
        forward = compare_bundles(self.left, self.right)
        backward = compare_bundles(self.right, self.left)
        self.assertEqual(forward["left"]["bundle_sha256"], self.hashes[0])
        self.assertEqual(forward["right"]["bundle_sha256"], self.hashes[1])
        self.assertEqual(backward["left"], forward["right"])
        self.assertEqual(backward["right"], forward["left"])
        self.assertEqual(forward["deltas"]["raw"]["records"], 1)
        self.assertEqual(backward["deltas"]["raw"]["records"], -1)
        self.assertNotIn("private-host", json.dumps(forward))
        self.assertEqual(self.left.read_bytes(), self.originals[0])
        self.assertEqual(self.right.read_bytes(), self.originals[1])
        self.assertEqual(
            self.workspace.read_bytes(), b"user workspace remains unchanged"
        )

    def test_wrong_pins_or_tampering_reject_before_a_result(self):
        for left_hash, right_hash in (
            ("0" * 64, self.hashes[1]),
            (self.hashes[0], "0" * 64),
        ):
            with self.subTest(left=left_hash), self.assertRaises(DeliveryError):
                compare_bundles(
                    self.left,
                    self.right,
                    left_sha256=left_hash,
                    right_sha256=right_hash,
                )
        self.right.write_bytes(self.originals[1] + b"tampered")
        for kwargs in (
            {},
            {"left_sha256": self.hashes[0], "right_sha256": self.hashes[1]},
        ):
            with self.subTest(pinned=bool(kwargs)), self.assertRaises(DeliveryError):
                compare_bundles(self.left, self.right, **kwargs)
        self.assertEqual(
            self.workspace.read_bytes(), b"user workspace remains unchanged"
        )

    def test_two_source_path_replacements_keep_the_snapshots_actually_read(self):
        changed = []

        def replace_after_snapshot(path, target):
            digest_and_size = _snapshot(path, target)
            replacement = path.with_name(path.stem + "-replacement.zip")
            replacement.write_bytes(self.originals[1 if path == self.left else 0])
            os.replace(replacement, path)
            changed.append(path)
            return digest_and_size

        with patch("signaltrail.delivery.verified._snapshot", replace_after_snapshot):
            result = compare_bundles(
                self.left,
                self.right,
                left_sha256=self.hashes[0],
                right_sha256=self.hashes[1],
            )
        self.assertEqual(changed, [self.left, self.right])
        self.assertEqual(result["left"]["bundle_sha256"], self.hashes[0])
        self.assertEqual(result["right"]["bundle_sha256"], self.hashes[1])
        self.assertEqual(result["deltas"]["raw"]["records"], 1)
        self.assertEqual(self.left.read_bytes(), self.originals[1])
        self.assertEqual(self.right.read_bytes(), self.originals[0])

    def test_same_path_can_resolve_to_two_versions_and_both_pins_apply(self):
        def compare_after_replacement(right_hash):
            self.left.write_bytes(self.originals[0])
            replacement = self.root / "replacement.zip"
            replacement.write_bytes(self.originals[1])
            calls = []

            def replace_after_first_snapshot(path, target):
                digest_and_size = _snapshot(path, target)
                calls.append(path)
                if len(calls) == 1:
                    os.replace(replacement, path)
                return digest_and_size

            with patch(
                "signaltrail.delivery.verified._snapshot", replace_after_first_snapshot
            ):
                result = compare_bundles(
                    self.left,
                    self.left,
                    left_sha256=self.hashes[0],
                    right_sha256=right_hash,
                )
            self.assertEqual(calls, [self.left, self.left])
            return result

        result = compare_after_replacement(self.hashes[1])
        self.assertEqual(result["left"]["bundle_sha256"], self.hashes[0])
        self.assertEqual(result["right"]["bundle_sha256"], self.hashes[1])
        with self.assertRaises(DeliveryError):
            compare_after_replacement(self.hashes[0])

    def test_receipt_structure_and_types_are_recomputed_not_trusted(self):
        result = compare_bundles(self.left, self.right)
        receipt = self.root / "receipt.json"
        receipt.write_text(json.dumps(result, indent=2), encoding="utf-8")
        verified = verify_comparison(
            self.left,
            self.right,
            receipt,
            left_sha256=self.hashes[0],
            right_sha256=self.hashes[1],
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(
            (verified["left_sha256"], verified["right_sha256"]), tuple(self.hashes)
        )
        with self.assertRaises(DeliveryError):
            verify_comparison(self.left, self.right, receipt, right_sha256="0" * 64)
        self.right.write_bytes(self.originals[1] + b"tampered")
        with self.assertRaises(DeliveryError):
            verify_comparison(self.left, self.right, receipt)
        self.right.write_bytes(self.originals[1])
        result["left"]["metrics"]["raw"]["records"] = True
        receipt.write_text(json.dumps(result), encoding="utf-8")
        with self.assertRaises(ValueError):
            verify_comparison(self.left, self.right, receipt)
        for content in ("[]", '{"extra":true}', '{"bad":1.0}', '{"bad":1,"bad":2}'):
            receipt.write_text(content, encoding="utf-8")
            with self.subTest(content=content), self.assertRaises(ValueError):
                verify_comparison(self.left, self.right, receipt)
        self.assertEqual(
            self.workspace.read_bytes(), b"user workspace remains unchanged"
        )

    def test_failure_cleans_both_private_snapshots(self):
        actual_factory = tempfile.TemporaryDirectory
        roots = []

        def tracked(*args, **kwargs):
            temporary = actual_factory(*args, **kwargs)
            if kwargs.get("prefix") == "signaltrail-verified-":
                roots.append(Path(temporary.name))
            return temporary

        with (
            patch("signaltrail.delivery.verified.tempfile.TemporaryDirectory", tracked),
            self.assertRaises(DeliveryError),
        ):
            compare_bundles(
                self.left,
                self.right,
                left_sha256=self.hashes[0],
                right_sha256="0" * 64,
            )
        self.assertEqual(len(roots), 2)
        self.assertTrue(all(not root.exists() for root in roots))
        self.assertEqual(self.left.read_bytes(), self.originals[0])
        self.assertEqual(self.right.read_bytes(), self.originals[1])
        self.assertEqual(
            self.workspace.read_bytes(), b"user workspace remains unchanged"
        )

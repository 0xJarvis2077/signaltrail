"""Offline CLI replay of a real three-bundle comparison receipt."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from signaltrail.alerts import evaluate_alerts, parse_alert_config
from signaltrail.correlation import correlate, parse_correlation_config
from signaltrail.delivery.bundle import export_bundle
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import Storage
from tests.test_delivery_export import ALERTS, CORRELATE, NORMALIZE, QUALITY, SOURCE
from tools.build import build


class VerifySeriesCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.sources.cleanup)
        root = Path(cls.sources.name)
        cls.bundle_bytes = []
        with Storage(root / "source.sqlite3") as store:
            for count in (1, 2, 3):
                events = [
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
                raw = store.store_raw(events, SOURCE)
                normal = normalize(store, raw, parse_config(NORMALIZE))
                quality = validate(store, normal, parse_quality_config(QUALITY))
                grouped = correlate(store, quality, parse_correlation_config(CORRELATE))
                alerted = evaluate_alerts(store, grouped, parse_alert_config(ALERTS))
                path = root / f"source-{count}.zip"
                export_bundle(store, alerted, path)
                cls.bundle_bytes.append(path.read_bytes())
        cls.digests = [hashlib.sha256(data).hexdigest() for data in cls.bundle_bytes]

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.paths = []
        for index, data in enumerate(self.bundle_bytes):
            path = self.root / f"bundle-{index}.zip"
            path.write_bytes(data)
            self.paths.append(path)
        self.receipt = self.root / "receipt.json"
        self.default_db = self.root / "signaltrail.sqlite3"
        self.package_root = Path(__file__).resolve().parents[1]

    def invoke(self, *args, archive=None):
        env = os.environ.copy()
        env.pop("PYTHONHOME", None)
        env.pop("PYTHONPATH", None)
        if archive is None:
            env["PYTHONPATH"] = str(self.package_root)
            entry = ["-m", "signaltrail"]
        else:
            entry = [str(archive)]
        return subprocess.run(
            [sys.executable, "-S", *entry, *map(str, args)],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )

    def pin_args(self, digests=None):
        pins = self.digests if digests is None else digests
        return [part for digest in pins for part in ("--sha256", digest)]

    def make_receipt(self, archive=None):
        result = self.invoke(
            "compare-series", *self.paths, *self.pin_args(), archive=archive
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(
            [item["bundle_sha256"] for item in report["bundles"]], self.digests
        )
        self.assertEqual(len(report["comparisons"]), 2)
        self.assertNotIn("private-host", result.stdout)
        self.receipt.write_text(result.stdout, encoding="utf-8")
        return report

    def assert_failure(self, *args):
        result = self.invoke(*args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertFalse(self.default_db.exists())

    def test_real_receipt_replays_without_a_workspace(self):
        self.make_receipt()
        for pins in (self.pin_args(), []):
            with self.subTest(pinned=bool(pins)):
                result = self.invoke("verify-series", self.receipt, *self.paths, *pins)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    json.loads(result.stdout),
                    {"verified": True, "bundle_sha256": self.digests},
                )
                self.assertFalse(self.default_db.exists())
        self.assertEqual([path.read_bytes() for path in self.paths], self.bundle_bytes)

    def test_wrong_pin_missing_pin_and_reordered_bundles_are_rejected(self):
        self.make_receipt()
        wrong = [*self.digests[:2], "0" * 64]
        self.assert_failure(
            "verify-series", self.receipt, *self.paths, *self.pin_args(wrong)
        )
        self.assert_failure(
            "verify-series", self.receipt, *self.paths, *self.pin_args(self.digests[:2])
        )
        self.assert_failure(
            "verify-series",
            self.receipt,
            *reversed(self.paths),
            *self.pin_args(list(reversed(self.digests))),
        )

    def test_modified_receipt_and_bundle_produce_no_success_output(self):
        report = self.make_receipt()
        report["comparisons"][0]["deltas"]["raw"]["records"] = 99
        self.receipt.write_text(json.dumps(report), encoding="utf-8")
        self.assert_failure("verify-series", self.receipt, *self.paths)
        self.make_receipt()
        self.paths[1].write_bytes(self.bundle_bytes[1] + b"tampered")
        self.assert_failure("verify-series", self.receipt, *self.paths)

    def test_offline_zipapp_compares_and_verifies(self):
        archive = build(self.root / "signaltrail.pyz")
        self.make_receipt(archive=archive)
        result = self.invoke(
            "verify-series",
            self.receipt,
            *self.paths,
            *self.pin_args(),
            archive=archive,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout),
            {"verified": True, "bundle_sha256": self.digests},
        )
        self.assertFalse(self.default_db.exists())

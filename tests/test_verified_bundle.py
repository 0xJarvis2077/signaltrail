"""A verified bundle exposes only one private, context-bound snapshot."""

import hashlib
import os
import sqlite3
import tempfile
import threading
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts import evaluate_alerts, parse_alert_config
from signaltrail.correlation import correlate, parse_correlation_config
from signaltrail.delivery.bundle import DeliveryError, export_bundle
from signaltrail.delivery.verified import open_verified_bundle
from signaltrail.delivery.verify import _snapshot
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import Storage
from tests.test_delivery_export import ALERTS, CORRELATE, NORMALIZE, QUALITY, SOURCE


class VerifiedBundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bundle, self.exported = self.make_bundle("first")

    def make_bundle(self, label):
        path = self.root / f"{label}.sqlite3"
        destination = self.root / f"{label}.zip"
        with Storage(path) as store:
            raw = store.store_raw(
                [
                    (
                        1,
                        {
                            "time": "2026-01-01T00:00:00Z",
                            "level": "error",
                            "host": label,
                        },
                    )
                ],
                SOURCE,
            )
            normal = normalize(store, raw, parse_config(NORMALIZE))
            quality = validate(store, normal, parse_quality_config(QUALITY))
            grouped = correlate(store, quality, parse_correlation_config(CORRELATE))
            alerted = evaluate_alerts(store, grouped, parse_alert_config(ALERTS))
            result = export_bundle(store, alerted, destination)
        return destination, result

    def test_verified_snapshot_is_read_only_and_report_is_a_fresh_copy(self):
        original = self.bundle.read_bytes()
        with open_verified_bundle(self.bundle, self.exported["sha256"]) as verified:
            catalog = verified.catalog
            self.assertEqual(verified.sha256, hashlib.sha256(original).hexdigest())
            self.assertEqual(verified.size, len(original))
            self.assertEqual(verified.root_artifact, self.exported["root_artifact"])
            self.assertEqual(verified.report["root_artifact"], verified.root_artifact)
            changed = verified.report
            changed["lineage"][0]["metadata"].clear()
            self.assertTrue(verified.report["lineage"][0]["metadata"])
            self.assertEqual(catalog.stat().st_mode & 0o222, 0)
            with closing(
                sqlite3.connect(catalog.as_uri() + "?mode=ro&immutable=1", uri=True)
            ) as conn:
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 5
                )
                with self.assertRaises(sqlite3.OperationalError):
                    conn.execute("DELETE FROM artifacts")
        self.assertFalse(catalog.exists())
        self.assertFalse(catalog.parent.exists())
        self.assertEqual(self.bundle.read_bytes(), original)

    def test_source_path_can_be_replaced_twice_without_changing_snapshot(self):
        second, _ = self.make_bundle("second")
        third, third_export = self.make_bundle("third")
        calls = []

        def snapshot_then_replace(path, target):
            result = _snapshot(path, target)
            calls.append(path)
            os.replace(second, self.bundle)
            return result

        with (
            patch("signaltrail.delivery.verified._snapshot", snapshot_then_replace),
            open_verified_bundle(self.bundle, self.exported["sha256"]) as verified,
        ):
            os.replace(third, self.bundle)
            self.assertEqual(verified.sha256, self.exported["sha256"])
            self.assertEqual(verified.root_artifact, self.exported["root_artifact"])
            self.assertEqual(
                verified.report["root_artifact"], self.exported["root_artifact"]
            )
            with closing(
                sqlite3.connect(
                    verified.catalog.as_uri() + "?mode=ro&immutable=1", uri=True
                )
            ) as conn:
                self.assertIsNotNone(
                    conn.execute(
                        "SELECT 1 FROM artifacts WHERE id=?",
                        (self.exported["root_artifact"],),
                    ).fetchone()
                )
        self.assertEqual(calls, [self.bundle])
        self.assertEqual(
            hashlib.sha256(self.bundle.read_bytes()).hexdigest(), third_export["sha256"]
        )

    def test_errors_clean_private_files_and_do_not_enter_context(self):
        real_temporary = tempfile.TemporaryDirectory
        roots = []

        def tracked_temporary(*args, **kwargs):
            temporary = real_temporary(*args, **kwargs)
            if kwargs.get("prefix") == "signaltrail-verified-":
                roots.append(Path(temporary.name))
            return temporary

        data = self.bundle.read_bytes()
        tampered = self.root / "tampered.zip"
        self.assertIn(b'"host":"first"', data)
        tampered.write_bytes(data.replace(b'"host":"first"', b'"host":"fIrst"', 1))
        malicious = self.root / "malicious.zip"
        with zipfile.ZipFile(malicious, "w") as archive:
            archive.writestr("../../escaped", b"bad")
        with patch(
            "signaltrail.delivery.verified.tempfile.TemporaryDirectory",
            tracked_temporary,
        ):
            for path, digest in (
                (self.bundle, "0" * 64),
                (tampered, None),
                (malicious, None),
                (self.root / "missing.zip", None),
                (self.root, None),
            ):
                with (
                    self.subTest(path=path),
                    self.assertRaises(DeliveryError),
                    open_verified_bundle(path, digest),
                ):
                    self.fail("invalid input was exposed")
            self.assertEqual(len(roots), 5)
            self.assertTrue(all(not root.exists() for root in roots))
            self.assertFalse((self.root.parent / "escaped").exists())

    def test_body_exception_is_preserved_and_snapshot_is_removed(self):
        with (
            self.assertRaisesRegex(OSError, "caller error"),
            open_verified_bundle(self.bundle) as verified,
        ):
            catalog = verified.catalog
            raise OSError("caller error")
        self.assertFalse(catalog.exists())
        self.assertFalse(catalog.parent.exists())

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires no-follow open support")
    def test_symlink_source_is_rejected(self):
        link = self.root / "source-link.zip"
        link.symlink_to(self.bundle)
        with self.assertRaises(DeliveryError), open_verified_bundle(link):
            self.fail("symlink source was exposed")

    def test_invalid_expected_digest_is_rejected(self):
        for digest in ("a" * 63, "F" * 64, "not a digest"):
            with (
                self.subTest(digest=digest),
                self.assertRaisesRegex(DeliveryError, "expected SHA-256"),
                open_verified_bundle(self.bundle, digest),
            ):
                self.fail("invalid digest was accepted")

    def test_concurrent_readers_have_independent_lifetimes(self):
        barrier = threading.Barrier(2)

        def read_one():
            with open_verified_bundle(self.bundle, self.exported["sha256"]) as verified:
                catalog = verified.catalog
                barrier.wait(timeout=20)
                self.assertTrue(catalog.is_file())
                return catalog, verified.report["root_artifact"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            values = list(pool.map(lambda _: read_one(), range(2)))
        self.assertNotEqual(values[0][0], values[1][0])
        self.assertTrue(
            all(
                identifier == self.exported["root_artifact"] for _, identifier in values
            )
        )
        self.assertTrue(all(not path.exists() for path, _ in values))

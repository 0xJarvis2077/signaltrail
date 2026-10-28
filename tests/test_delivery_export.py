"""Delivery export security, isolation and deterministic bytes."""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts import evaluate_alerts, parse_alert_config
from signaltrail.correlation import correlate, parse_correlation_config
from signaltrail.delivery import DeliveryError, export_bundle
from signaltrail.delivery import bundle as bundle_module
from signaltrail.delivery.bundle import _standalone_catalog
from signaltrail.delivery.report import make_report
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import ArtifactCorrupt, Limits, Storage
from signaltrail.storage.encoding import json_bytes

NORMALIZE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": None,
    "severity_map": {"error": "error"},
    "on_error": "fail",
}
QUALITY = {"version": 1, "rules": [{"id": "host", "op": "required", "field": "entity"}]}
CORRELATE = {"version": 1, "window_seconds": 60}
ALERTS = {
    "version": 1,
    "rules": [{"id": "a", "severity": "error", "min_count": 1, "level": "warning"}],
}
SOURCE = {"source_sha256": "a" * 64, "source_size": 10}


class DeliveryExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "source.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.raw = self.store.store_raw(
            [
                (
                    1,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "error",
                        "host": "private-host",
                    },
                )
            ],
            SOURCE,
        )
        self.normalized = normalize(self.store, self.raw, parse_config(NORMALIZE))
        self.validated = validate(
            self.store, self.normalized, parse_quality_config(QUALITY)
        )
        self.correlated = correlate(
            self.store, self.validated, parse_correlation_config(CORRELATE)
        )
        self.alerted = evaluate_alerts(
            self.store, self.correlated, parse_alert_config(ALERTS)
        )
        self.unrelated = self.store.store_raw(
            [(1, {"unused": True})],
            {
                "source_sha256": "b" * 64,
                "source_size": 1,
            },
        )

    def ids(self):
        return {artifact.id for artifact in self.store.list_artifacts()}

    def temp_bundles(self, root=None):
        return list((root or self.root).glob(".signaltrail-*.tmp"))

    def test_bundle_contains_only_verified_lineage_and_canonical_manifest(self):
        target = self.root / "delivery.zip"
        before_ids, before_changes = self.ids(), self.store._connection.total_changes
        report = make_report(self.store, self.alerted)
        result = export_bundle(self.store, self.alerted, target)
        data = target.read_bytes()
        self.assertEqual(
            result,
            {
                "root_artifact": self.alerted,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            },
        )
        self.assertEqual(self.ids(), before_ids)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        self.assertEqual(self.temp_bundles(), [])
        self.assertEqual(target.stat().st_mode & 0o077, 0)
        with zipfile.ZipFile(target) as archive:
            self.assertEqual(
                archive.namelist(), ["catalog.sqlite3", "report.json", "manifest.json"]
            )
            for info in archive.infolist():
                self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(info.flag_bits & 8, 0)
                self.assertEqual(info.extra, b"")
            catalog = archive.read("catalog.sqlite3")
            self.assertEqual(archive.read("report.json"), report)
            manifest_bytes = archive.read("manifest.json")
            manifest = json.loads(manifest_bytes)
            self.assertEqual(manifest_bytes, json_bytes(manifest))
            self.assertEqual(
                manifest,
                {
                    "version": 1,
                    "root_artifact": self.alerted,
                    "catalog_sha256": hashlib.sha256(catalog).hexdigest(),
                    "catalog_size": len(catalog),
                    "report_sha256": hashlib.sha256(report).hexdigest(),
                    "report_size": len(report),
                },
            )
        copied = self.root / "copied.sqlite"
        copied.write_bytes(catalog)
        with closing(sqlite3.connect(copied)) as conn:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode").fetchone()[0], "delete"
            )
            self.assertEqual(conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
        with Storage(copied) as scratch:
            self.assertEqual(
                {item.id for item in scratch.list_artifacts()},
                {
                    self.raw,
                    self.normalized,
                    self.validated,
                    self.correlated,
                    self.alerted,
                },
            )
            self.assertNotIn(
                self.unrelated, {item.id for item in scratch.list_artifacts()}
            )
            self.assertEqual(make_report(scratch, self.alerted), report)

    def test_repeated_export_is_byte_identical_in_same_environment(self):
        first = self.root / "one.zip"
        second = self.root / "two.zip"
        one = export_bundle(self.store, self.alerted, first)
        two = export_bundle(self.store, self.alerted, second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(one, two)

    def test_existing_file_directory_and_symlinks_are_never_overwritten(self):
        existing = self.root / "existing"
        existing.write_text("keep", encoding="utf-8")
        directory = self.root / "directory"
        directory.mkdir()
        link = self.root / "link"
        link.symlink_to(existing)
        dangling = self.root / "dangling"
        dangling.symlink_to(self.root / "absent")
        for target in (existing, directory, link, dangling):
            with (
                self.subTest(target=target),
                self.assertRaisesRegex(DeliveryError, "already exists"),
            ):
                export_bundle(self.store, self.alerted, target)
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
        self.assertTrue(link.is_symlink())
        self.assertTrue(dangling.is_symlink())
        self.assertEqual(self.temp_bundles(), [])

    def test_competing_destination_is_not_replaced_and_staging_is_removed(self):
        target = self.root / "race.zip"
        actual_publish = bundle_module._publish_fd

        def competing(source_fd, directory_fd, destination):
            fd = os.open(
                destination,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
                dir_fd=directory_fd,
            )
            with os.fdopen(fd, "wb") as output:
                output.write(b"other writer")
            return actual_publish(source_fd, directory_fd, destination)

        with (
            patch("signaltrail.delivery.bundle._publish_fd", competing),
            self.assertRaisesRegex(DeliveryError, "already exists"),
        ):
            export_bundle(self.store, self.alerted, target)
        self.assertEqual(target.read_bytes(), b"other writer")
        self.assertEqual(self.temp_bundles(), [])

    def test_replaced_parent_directory_cannot_redirect_publication(self):
        directory = self.root / "output"
        directory.mkdir()
        moved = self.root / "original-output"
        target = directory / "result.zip"
        actual_publish = bundle_module._publish_fd

        def replace_directory(source_fd, directory_fd, destination):
            directory.rename(moved)
            directory.mkdir()
            return actual_publish(source_fd, directory_fd, destination)

        with (
            patch("signaltrail.delivery.bundle._publish_fd", replace_directory),
            self.assertRaisesRegex(DeliveryError, "directory changed"),
        ):
            export_bundle(self.store, self.alerted, target)
        self.assertFalse(target.exists())
        # The target name is not unlinked after the race: another writer could
        # have replaced it and conditional unlink has its own race.
        self.assertTrue((moved / "result.zip").is_file())
        self.assertEqual(self.temp_bundles(directory), [])
        self.assertEqual(self.temp_bundles(moved), [])

    def test_failed_write_and_descriptor_publication_leave_no_output(self):
        target = self.root / "failure.zip"
        with (
            patch(
                "signaltrail.delivery.bundle._write_zip",
                side_effect=OSError("disk full"),
            ),
            self.assertRaises(OSError),
        ):
            export_bundle(self.store, self.alerted, target)
        self.assertFalse(target.exists())
        self.assertEqual(self.temp_bundles(), [])
        with (
            patch(
                "signaltrail.delivery.bundle._publish_fd",
                side_effect=DeliveryError("cannot publish safely"),
            ),
            self.assertRaisesRegex(DeliveryError, "cannot publish"),
        ):
            export_bundle(self.store, self.alerted, target)
        self.assertFalse(target.exists())
        self.assertEqual(self.temp_bundles(), [])

    def test_unrelated_temporary_name_cannot_replace_verified_descriptor(self):
        target = self.root / "descriptor.zip"
        competing_file = self.root / ".signaltrail-foreign.tmp"
        actual_publish = bundle_module._publish_fd

        def interfere(source_fd, directory_fd, name):
            competing_file.write_bytes(b"unrelated process data")
            return actual_publish(source_fd, directory_fd, name)

        with patch("signaltrail.delivery.bundle._publish_fd", interfere):
            result = export_bundle(self.store, self.alerted, target)
        self.assertEqual(
            hashlib.sha256(target.read_bytes()).hexdigest(), result["sha256"]
        )
        self.assertEqual(competing_file.read_bytes(), b"unrelated process data")

    def test_verifier_failure_never_reaches_publication(self):
        target = self.root / "verification-failure.zip"
        with (
            patch(
                "signaltrail.delivery.verify.verify_stream",
                side_effect=DeliveryError("invalid bundle"),
            ),
            patch("signaltrail.delivery.bundle._publish_fd") as publish,
            self.assertRaisesRegex(DeliveryError, "invalid bundle"),
        ):
            export_bundle(self.store, self.alerted, target)
        publish.assert_not_called()
        self.assertFalse(target.exists())

    def test_custom_catalog_limits_cannot_produce_unverifiable_bundle(self):
        self.store.limits = Limits(metadata_bytes=100_000)
        raw = self.store.store_raw(
            [],
            {
                "source_sha256": "e" * 64,
                "source_size": 0,
                "comment": "x" * 70_000,
            },
        )
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        validated = validate(self.store, normalized, parse_quality_config(QUALITY))
        correlated = correlate(
            self.store, validated, parse_correlation_config(CORRELATE)
        )
        alerted = evaluate_alerts(self.store, correlated, parse_alert_config(ALERTS))
        target = self.root / "over-verifier-budget.zip"
        with self.assertRaisesRegex(
            DeliveryError, "catalog artifact exceeds resource limit"
        ):
            export_bundle(self.store, alerted, target)
        self.assertFalse(target.exists())

    def test_size_limits_fail_without_publishing(self):
        target = self.root / "oversized.zip"
        for key, value in (
            ("MAX_CATALOG_BYTES", 1),
            ("MAX_REPORT_BYTES", 1),
            ("MAX_MANIFEST_BYTES", 1),
            ("MAX_BUNDLE_BYTES", 100),
        ):
            with (
                self.subTest(key=key),
                patch(f"signaltrail.delivery.bundle.{key}", value),
            ):
                with self.assertRaises(DeliveryError):
                    export_bundle(self.store, self.alerted, target)
                self.assertFalse(target.exists())
                self.assertEqual(self.temp_bundles(), [])

    def test_unsupported_safe_publication_fails_closed(self):
        target = self.root / "unsupported.zip"
        with (
            patch("signaltrail.delivery.bundle._DIRFD_SUPPORTED", False),
            self.assertRaisesRegex(
                DeliveryError, "directory-relative publication is unavailable"
            ),
        ):
            export_bundle(self.store, self.alerted, target)
        self.assertFalse(target.exists())
        self.assertEqual(self.temp_bundles(), [])

    def test_wal_catalog_is_checkpointed_and_converted_to_standalone(self):
        path = self.root / "wal.sqlite"
        with closing(sqlite3.connect(path, isolation_level=None)) as conn:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal"
            )
            conn.execute("CREATE TABLE t (value TEXT)")
            conn.execute("INSERT INTO t VALUES ('kept')")
        _standalone_catalog(path)
        with closing(sqlite3.connect(path)) as conn:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode").fetchone()[0], "delete"
            )
            self.assertEqual(conn.execute("SELECT value FROM t").fetchone()[0], "kept")
        self.assertFalse(path.with_name(path.name + "-wal").exists())

    def test_corrupt_ancestor_and_forged_alerts_are_rejected(self):
        target = self.root / "invalid.zip"
        forged = self.store.store(
            "alerted",
            self.correlated,
            {
                "alert_version": 1,
                "config": parse_alert_config(ALERTS).as_dict(),
            },
            [(1, {"group": {}, "alerts": []})],
        )
        with self.assertRaisesRegex(ValueError, "alert rows"):
            export_bundle(self.store, forged, target)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(
                "UPDATE records SET value=? WHERE artifact_id=?", ("{}", self.raw)
            )
        with self.assertRaises(ArtifactCorrupt):
            export_bundle(self.store, self.alerted, target)
        self.assertFalse(target.exists())
        self.assertEqual(self.temp_bundles(), [])

    def test_source_snapshot_stays_consistent_while_another_connection_changes_it(self):
        with closing(sqlite3.connect(self.path)) as conn:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal"
            )
        original = make_report
        changed = False

        def competing_report(store, artifact_id):
            nonlocal changed
            report = original(store, artifact_id)
            if store is self.store and not changed:
                changed = True
                with closing(sqlite3.connect(self.path)) as conn, conn:
                    conn.execute(
                        "UPDATE records SET value=? WHERE artifact_id=?",
                        ("{}", self.raw),
                    )
            return report

        target = self.root / "snapshot.zip"
        with patch("signaltrail.delivery.bundle.make_report", competing_report):
            export_bundle(self.store, self.alerted, target)
        with zipfile.ZipFile(target) as archive:
            copied = self.root / "from-snapshot.sqlite"
            copied.write_bytes(archive.read("catalog.sqlite3"))
            saved_report = archive.read("report.json")
        with Storage(copied) as scratch:
            self.assertEqual(make_report(scratch, self.alerted), saved_report)
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(self.alerted)

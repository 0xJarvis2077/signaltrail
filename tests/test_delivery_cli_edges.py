"""Delivery CLI failure boundaries and independent verification."""

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path

from signaltrail.storage import Storage

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class DeliveryCliEdgesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "case.sqlite"
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        source = self.root / "events.jsonl"
        source.write_text(
            '{"time":"2026-01-01T00:00:00Z","level":"error",'
            '"host":"private-host","message":"private-message"}\n',
            encoding="utf-8",
        )
        mapping = self.write_json(
            "mapping.json",
            {
                "version": 1,
                "timestamp": "/time",
                "severity": "/level",
                "entity": "/host",
                "message": "/message",
                "severity_map": {"error": "error"},
                "on_error": "quarantine",
            },
        )
        quality = self.write_json(
            "quality.json",
            {
                "version": 1,
                "rules": [
                    {"id": "host-required", "op": "required", "field": "entity"},
                ],
            },
        )
        correlation = self.write_json(
            "correlation.json", {"version": 1, "window_seconds": 60}
        )
        self.recipe = {
            "version": 1,
            "rules": [
                {
                    "id": "spike",
                    "severity": "error",
                    "min_count": 1,
                    "level": "critical",
                },
            ],
        }
        alerts = self.write_json("alerts.json", self.recipe)
        self.raw = self.success("ingest", str(source), "--format", "jsonl")[
            "artifact_id"
        ]
        self.normalized = self.success("normalize", self.raw, "--config", str(mapping))[
            "artifact_id"
        ]
        self.validated = self.success(
            "validate", self.normalized, "--config", str(quality)
        )["artifact_id"]
        self.correlated = self.success(
            "correlate", self.validated, "--config", str(correlation)
        )["artifact_id"]
        self.alerted = self.success("alert", self.correlated, "--config", str(alerts))[
            "artifact_id"
        ]

    def write_json(self, name: str, value: dict) -> Path:
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def invoke(
        self, *args: str, cwd: Path | None = None, with_db: bool = True
    ) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(PROJECT_ROOT)
        environment["TMPDIR"] = str(self.scratch)
        command = [sys.executable, "-S", "-m", "signaltrail"]
        if with_db:
            command.extend(("--db", str(self.db)))
        return subprocess.run(
            command + list(args),
            cwd=cwd or PROJECT_ROOT,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )

    def success(self, *args: str, **kwargs) -> dict:
        result = self.invoke(*args, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def failure(self, *args: str, **kwargs) -> str:
        result = self.invoke(*args, **kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        return json.loads(result.stderr)["error"]

    def ids(self) -> list[str]:
        return [item["id"] for item in self.success("list")["artifacts"]]

    def assert_scratch_empty(self) -> None:
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_repeatable_export_and_receiver_has_no_default_database(self) -> None:
        before = self.ids()
        first, second = self.root / "first.zip", self.root / "second.zip"
        one = self.success("export-bundle", self.alerted, str(first))
        two = self.success("export-bundle", self.alerted, str(second))
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(one, two)
        self.assertEqual(one["sha256"], hashlib.sha256(first.read_bytes()).hexdigest())
        self.assertEqual(one["bytes"], first.stat().st_size)
        self.assertEqual(self.ids(), before)
        receiver = self.root / "receiver"
        receiver.mkdir()
        result = self.success(
            "verify-bundle",
            str(first),
            "--sha256",
            one["sha256"],
            cwd=receiver,
            with_db=False,
        )
        self.assertEqual(
            result,
            {
                "verified": True,
                "root_artifact": self.alerted,
                "sha256": one["sha256"],
                "bytes": one["bytes"],
            },
        )
        self.assertFalse((receiver / "signaltrail.sqlite3").exists())
        self.assertEqual(list(receiver.iterdir()), [])
        self.assertNotIn("private-", json.dumps(result))
        self.assert_scratch_empty()

    def test_existing_file_directory_and_links_are_not_overwritten(self) -> None:
        existing = self.root / "existing"
        existing.write_text("keep", encoding="utf-8")
        directory = self.root / "folder"
        directory.mkdir()
        link = self.root / "link"
        link.symlink_to(existing)
        dangling = self.root / "dangling"
        dangling.symlink_to(self.root / "missing")
        before = self.ids()
        for target in (existing, directory, link, dangling):
            with self.subTest(target=target):
                self.assertIn(
                    "already exists",
                    self.failure("export-bundle", self.alerted, str(target)),
                )
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
        self.assertTrue(directory.is_dir())
        self.assertTrue(link.is_symlink())
        self.assertTrue(dangling.is_symlink())
        self.assertEqual(self.ids(), before)
        self.assert_scratch_empty()

    def test_digest_mismatch_and_bundle_tampering_fail_without_receiver_database(
        self,
    ) -> None:
        bundle = self.root / "evidence.zip"
        result = self.success("export-bundle", self.alerted, str(bundle))
        receiver = self.root / "receiver"
        receiver.mkdir()
        error = self.failure(
            "verify-bundle",
            str(bundle),
            "--sha256",
            "0" * 64,
            cwd=receiver,
            with_db=False,
        )
        self.assertIn("SHA-256", error)
        data = bytearray(bundle.read_bytes())
        data[0] ^= 1
        bundle.write_bytes(data)
        error = self.failure("verify-bundle", str(bundle), cwd=receiver, with_db=False)
        self.assertTrue(error)
        self.assertNotIn("private-", error)
        self.assertFalse((receiver / "signaltrail.sqlite3").exists())
        self.assert_scratch_empty()
        self.assertEqual(len(result["sha256"]), 64)

    def test_corrupt_ancestor_prevents_export_and_leaves_no_output(self) -> None:
        before = self.ids()
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (self.raw,)
            )
        destination = self.root / "should-not-exist.zip"
        error = self.failure("export-bundle", self.alerted, str(destination))
        self.assertIn("integrity", error.lower())
        self.assertNotIn("private-", error)
        self.assertFalse(destination.exists())
        self.assertEqual(self.ids(), before)
        self.assert_scratch_empty()

    def test_hash_valid_semantic_forgery_prevents_export(self) -> None:
        with Storage(self.db) as store:
            rows = deepcopy(list(store.iterate(self.alerted, "alerted")))
            rows[0][1]["alerts"][0]["observed"] = True
            forged = store.store(
                "alerted",
                self.correlated,
                {"alert_version": 1, "config": self.recipe},
                rows,
            )
            store.verify(forged, "alerted")
        before = self.ids()
        destination = self.root / "forged.zip"
        error = self.failure("export-bundle", forged, str(destination))
        self.assertIn("do not match", error)
        self.assertNotIn("private-", error)
        self.assertFalse(destination.exists())
        self.assertEqual(self.ids(), before)
        self.assert_scratch_empty()


if __name__ == "__main__":
    unittest.main()

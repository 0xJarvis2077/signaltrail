"""CLI inspection must not create or initialize a missing workspace."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ExistingWorkspaceCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "mapping.json"
        self.config.write_text(
            json.dumps(
                {
                    "version": 1,
                    "timestamp": "/time",
                    "severity": "/level",
                    "entity": "/host",
                    "message": "/message",
                    "severity_map": {"info": "info"},
                    "on_error": "fail",
                }
            ),
            encoding="utf-8",
        )
        self.source = self.root / "source.jsonl"
        self.source.write_text(
            json.dumps(
                {
                    "time": "2026-01-01T00:00:00Z",
                    "level": "info",
                    "host": "device",
                    "message": "ready",
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def command(self, database, *args):
        return subprocess.run(
            [
                sys.executable,
                "-S",
                "-m",
                "signaltrail",
                "--db",
                str(database),
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def read_commands(self):
        identifier = "0" * 64
        return (
            ("list",),
            ("inspect", identifier),
            ("normalize-preview", identifier, "--config", str(self.config)),
        )

    def assert_structured_failure(self, database, args):
        result = self.command(database, *args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        self.assertTrue(json.loads(result.stderr)["error"])

    def test_missing_database_and_parent_are_not_created(self):
        for missing_parent in (False, True):
            parent = self.root / "absent parent" if missing_parent else self.root
            database = parent / "missing.sqlite"
            for args in self.read_commands():
                with self.subTest(missing_parent=missing_parent, command=args[0]):
                    self.assert_structured_failure(database, args)
                    self.assertFalse(database.exists())
                    if missing_parent:
                        self.assertFalse(parent.exists())

    def test_empty_existing_database_is_not_initialized(self):
        database = self.root / "empty.sqlite"
        database.write_bytes(b"")
        for args in self.read_commands():
            with self.subTest(command=args[0]):
                self.assert_structured_failure(database, args)
                self.assertEqual(database.read_bytes(), b"")

    def test_ingest_creates_workspace_and_existing_read_commands_work(self):
        database = self.root / "new dir ?#%" / "workspace ?#%.sqlite"
        result = self.command(database, "ingest", str(self.source), "--format", "jsonl")
        self.assertEqual(result.returncode, 0, result.stderr)
        artifact = json.loads(result.stdout)["artifact_id"]
        self.assertTrue(database.is_file())

        listing = self.command(database, "list")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        self.assertEqual(
            [item["id"] for item in json.loads(listing.stdout)["artifacts"]], [artifact]
        )
        inspected = self.command(database, "inspect", artifact)
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        self.assertEqual(json.loads(inspected.stdout)["id"], artifact)
        preview = self.command(
            database, "normalize-preview", artifact, "--config", str(self.config)
        )
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(preview.stdout)["total"], 1)
        after = self.command(database, "list")
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertEqual(json.loads(after.stdout), json.loads(listing.stdout))


if __name__ == "__main__":
    unittest.main()

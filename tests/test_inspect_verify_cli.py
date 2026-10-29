"""Verified inspection checks complete lineage before showing metadata."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


class InspectVerifyCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "catalog.sqlite3"
        source = self.root / "events.jsonl"
        source.write_text(
            '{"time":"2026-01-01T00:00:00Z","level":"info",'
            '"host":"node","message":"ok"}\n',
            encoding="utf-8",
        )
        config = self.root / "normalize.json"
        config.write_text(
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
        self.raw_id = self.success("ingest", str(source), "--format", "jsonl")[
            "artifact_id"
        ]
        self.child_id = self.success(
            "normalize", self.raw_id, "--config", str(config)
        )["artifact_id"]

    def command(self, *args, database=None):
        return subprocess.run(
            [
                sys.executable,
                "-S",
                "-m",
                "signaltrail",
                "--db",
                str(self.database if database is None else database),
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def success(self, *args):
        result = self.command(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def assert_failure(self, *args, database=None):
        result = self.command(*args, database=database)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        self.assertTrue(json.loads(result.stderr)["error"])

    def test_verified_and_unverified_output_match_without_writes(self):
        before_list = self.success("list")
        before_database = self.database.read_bytes()
        for identifier in (self.raw_id, self.child_id):
            with self.subTest(identifier=identifier):
                expected = self.success("inspect", identifier)
                self.assertEqual(
                    self.success("inspect", identifier, "--verify"), expected
                )
        self.assertEqual(self.success("list"), before_list)
        self.assertEqual(self.database.read_bytes(), before_database)

    def test_damaged_artifact_or_ancestor_is_rejected_only_with_verify(self):
        for damaged_id in (self.child_id, self.raw_id):
            with self.subTest(damaged_id=damaged_id):
                before = self.success("inspect", self.child_id)
                with closing(sqlite3.connect(self.database)) as connection, connection:
                    original = connection.execute(
                        "SELECT value FROM records WHERE artifact_id=?", (damaged_id,)
                    ).fetchone()[0]
                    connection.execute(
                        "UPDATE records SET value=? WHERE artifact_id=?",
                        ("{}", damaged_id),
                    )
                try:
                    self.assertEqual(self.success("inspect", self.child_id), before)
                    self.assert_failure("inspect", self.child_id, "--verify")
                    self.assertEqual(len(self.success("list")["artifacts"]), 2)
                finally:
                    with (
                        closing(sqlite3.connect(self.database)) as connection,
                        connection,
                    ):
                        connection.execute(
                            "UPDATE records SET value=? WHERE artifact_id=?",
                            (original, damaged_id),
                        )

    def test_missing_workspace_or_invalid_id_does_not_create_workspace(self):
        absent = self.root / "absent" / "catalog.sqlite3"
        for identifier in (self.raw_id, "invalid-id"):
            with self.subTest(identifier=identifier):
                self.assert_failure("inspect", identifier, "--verify", database=absent)
                self.assertFalse(absent.exists())
                self.assertFalse(absent.parent.exists())
        self.assert_failure("inspect", "invalid-id", "--verify")

    def test_inspect_help_explains_verification_without_opening_database(self):
        absent = self.root / "absent" / "catalog.sqlite3"
        result = self.command("inspect", "--help", database=absent)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--verify", result.stdout)
        self.assertFalse(absent.exists())
        self.assertFalse(absent.parent.exists())


if __name__ == "__main__":
    unittest.main()

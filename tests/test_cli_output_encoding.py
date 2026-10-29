"""CLI JSON remains usable with restricted output encodings."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from signaltrail.cli import _json_for_stream


class JsonForStreamTests(unittest.TestCase):
    def test_cp1252_keeps_encodable_text_and_escapes_other_values(self):
        stream = SimpleNamespace(encoding="cp1252")
        for value, expected_readable in (("café", True), ("服务器", False)):
            with self.subTest(value=value):
                output = _json_for_stream({"value": value}, stream)
                self.assertEqual(json.loads(output), {"value": value})
                self.assertEqual(value in output, expected_readable)
                output.encode("cp1252")

    def test_unknown_encoding_uses_ascii_and_preserves_json_options(self):
        stream = SimpleNamespace(encoding=None)
        output = _json_for_stream(
            {"z": "中文", "a": "café"}, stream, sort_keys=True, allow_nan=False
        )
        self.assertEqual(json.loads(output), {"z": "中文", "a": "café"})
        self.assertTrue(output.isascii())
        self.assertLess(output.index('"a"'), output.index('"z"'))
        with self.assertRaises(ValueError):
            _json_for_stream({"value": float("nan")}, stream, allow_nan=False)


class CliOutputEncodingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "workspace.sqlite3"
        self.source = self.root / "events.jsonl"
        self.value = {"设备": "服务器", "time": "2026-01-02T01:02:03Z"}
        self.source.write_text(
            json.dumps(self.value, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        self.env = os.environ.copy()
        self.env.update(
            LC_ALL="C",
            PYTHONUTF8="0",
            PYTHONCOERCECLOCALE="0",
            PYTHONIOENCODING="ascii:strict",
        )

    def command(self, *args, env=None):
        return subprocess.run(
            [
                sys.executable,
                "-S",
                "-m",
                "signaltrail",
                "--db",
                str(self.database),
                *args,
            ],
            capture_output=True,
            env=self.env if env is None else env,
            timeout=10,
            check=False,
        )

    def ingest(self):
        result = self.command("ingest", str(self.source), "--format", "jsonl")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["artifact_id"]

    def test_ascii_output_preserves_values_and_field_names(self):
        artifact = self.ingest()
        result = self.command("events", artifact)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout)["events"][0]["value"], self.value)

        result = self.command("profile", artifact, "--timestamp-field", "/time")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        profile = json.loads(result.stdout)
        self.assertIn("/设备", [field["path"] for field in profile["fields"]])
        self.assertEqual(profile["timestamp"]["valid"], 1)

    def test_ascii_stderr_remains_valid_json_for_non_ascii_error(self):
        artifact = self.ingest()
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE artifacts SET kind=? WHERE id=?", ("类型", artifact)
            )
        result = self.command("profile", artifact)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn("类型", json.loads(result.stderr)["error"])
        self.assertNotIn(b"Traceback", result.stderr)

    def test_utf8_output_keeps_unicode_readable(self):
        artifact = self.ingest()
        env = self.env | {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8:strict"}
        result = self.command("events", artifact, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("服务器".encode("utf-8"), result.stdout)
        self.assertEqual(json.loads(result.stdout)["events"][0]["value"], self.value)


if __name__ == "__main__":
    unittest.main()

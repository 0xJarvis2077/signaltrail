"""Stage-six contract: deliver an independently verifiable investigation."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class DeliveryCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "case.sqlite3"
        source = self.root / "events.jsonl"
        source.write_text(
            '{"time":"2026-10-28T00:00:01Z","level":"error","host":"node"}\n',
            encoding="utf-8",
        )
        mapping = self.write_json(
            "mapping.json",
            {
                "version": 1,
                "timestamp": "/time",
                "severity": "/level",
                "entity": "/host",
                "message": None,
                "severity_map": {"error": "error"},
                "on_error": "quarantine",
            },
        )
        quality = self.write_json(
            "quality.json",
            {
                "version": 1,
                "rules": [{"id": "entity", "op": "required", "field": "entity"}],
            },
        )
        correlation = self.write_json(
            "correlation.json", {"version": 1, "window_seconds": 60}
        )
        alerts = self.write_json(
            "alerts.json",
            {
                "version": 1,
                "rules": [
                    {
                        "id": "one-error",
                        "severity": "error",
                        "min_count": 1,
                        "level": "critical",
                    },
                ],
            },
        )
        raw = self.run_ok("ingest", str(source), "--format", "jsonl")["artifact_id"]
        normalized = self.run_ok("normalize", raw, "--config", str(mapping))[
            "artifact_id"
        ]
        validated = self.run_ok("validate", normalized, "--config", str(quality))[
            "artifact_id"
        ]
        correlated = self.run_ok("correlate", validated, "--config", str(correlation))[
            "artifact_id"
        ]
        self.alerted = self.run_ok("alert", correlated, "--config", str(alerts))[
            "artifact_id"
        ]

    def write_json(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def invoke(self, *arguments, database=None):
        return subprocess.run(
            [
                sys.executable,
                "-S",
                "-m",
                "signaltrail",
                "--db",
                str(database or self.db),
                *arguments,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def run_ok(self, *arguments, database=None):
        result = self.invoke(*arguments, database=database)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_delivery_verifies_without_original_workspace(self):
        destination = self.root / "evidence.zip"
        result = self.run_ok("export-bundle", self.alerted, str(destination))
        expected = hashlib.sha256(destination.read_bytes()).hexdigest()
        self.assertEqual(result["sha256"], expected)
        self.db.unlink()
        receiver_db = self.root / "not-created.sqlite3"
        verified = self.run_ok(
            "verify-bundle",
            str(destination),
            "--sha256",
            expected,
            database=receiver_db,
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["root_artifact"], self.alerted)
        self.assertFalse(receiver_db.exists())
        wrong = self.invoke(
            "verify-bundle",
            str(destination),
            "--sha256",
            "0" * 64,
            database=receiver_db,
        )
        self.assertNotEqual(wrong.returncode, 0)
        self.assertFalse(receiver_db.exists())


if __name__ == "__main__":
    unittest.main()

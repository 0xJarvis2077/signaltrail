"""Stage-two contract: normalize events from an imported artifact."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class NormalizeCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "case.sqlite3"
        self.config = self.root / "mapping.json"
        self.mapping = {
            "version": 1,
            "timestamp": "/time",
            "severity": "/level",
            "entity": "/host",
            "message": "/message",
            "severity_map": {"info": "info", "warn": "warning"},
            "on_error": "quarantine",
        }
        self.config.write_text(json.dumps(self.mapping), encoding="utf-8")
        source = self.root / "events.jsonl"
        source.write_text(
            '{"time":"2026-10-28T03:00:00+03:00","level":"WARN","host":"edge-a","message":"retry"}\n'
            '{"time":"bad","level":"info","host":"edge-b","message":"start"}\n',
            encoding="utf-8",
        )
        imported = self.invoke("ingest", str(source), "--format", "jsonl")
        self.assertEqual(imported.returncode, 0, imported.stderr)
        self.raw_id = json.loads(imported.stdout)["artifact_id"]

    def invoke(self, *arguments):
        return subprocess.run(
            [
                sys.executable,
                "-S",
                "-m",
                "signaltrail",
                "--db",
                str(self.db),
                *arguments,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_normalize_preserves_lineage_and_reports_invalid_fields(self):
        result = self.invoke("normalize", self.raw_id, "--config", str(self.config))
        self.assertEqual(result.returncode, 0, result.stderr)
        identifier = json.loads(result.stdout)["artifact_id"]
        header = self.invoke("inspect", identifier)
        self.assertEqual(header.returncode, 0, header.stderr)
        self.assertEqual(json.loads(header.stdout)["kind"], "normalized")
        self.assertEqual(json.loads(header.stdout)["parent_id"], self.raw_id)
        events = self.invoke("events", identifier)
        self.assertEqual(events.returncode, 0, events.stderr)
        rows = json.loads(events.stdout)["events"]
        self.assertEqual([row["line"] for row in rows], [1, 2])
        self.assertEqual(rows[0]["value"]["timestamp"], "2026-10-28T00:00:00.000000Z")
        self.assertEqual(rows[0]["value"]["severity"], "warning")
        self.assertEqual(rows[0]["value"]["issues"], [])
        self.assertEqual(rows[1]["value"]["timestamp"], None)
        self.assertIn(
            {"field": "timestamp", "code": "invalid_timestamp"},
            rows[1]["value"]["issues"],
        )
        repeated = self.invoke("normalize", self.raw_id, "--config", str(self.config))
        self.assertEqual(json.loads(repeated.stdout)["artifact_id"], identifier)

    def test_fail_policy_does_not_publish_partial_output(self):
        self.mapping["on_error"] = "fail"
        self.config.write_text(json.dumps(self.mapping), encoding="utf-8")
        result = self.invoke("normalize", self.raw_id, "--config", str(self.config))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("timestamp", result.stderr)
        listing = self.invoke("list")
        self.assertEqual(len(json.loads(listing.stdout)["artifacts"]), 1)


if __name__ == "__main__":
    unittest.main()

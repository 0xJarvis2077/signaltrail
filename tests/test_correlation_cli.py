"""Stage-four contract: correlate validated events with source evidence."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class CorrelationCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "case.sqlite3"
        source = self.root / "events.jsonl"
        source.write_text(
            '{"time":"2026-10-28T00:00:01Z","level":"info","host":"node"}\n'
            '{"time":"2026-10-28T00:00:50Z","level":"error","host":"node"}\n'
            '{"time":"bad","level":"info","host":"node"}\n',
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
                "severity_map": {"info": "info", "error": "error"},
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
        self.correlation = self.write_json(
            "correlation.json", {"version": 1, "window_seconds": 60}
        )
        raw = self.run_ok("ingest", str(source), "--format", "jsonl")["artifact_id"]
        normalized = self.run_ok("normalize", raw, "--config", str(mapping))[
            "artifact_id"
        ]
        self.validated = self.run_ok("validate", normalized, "--config", str(quality))[
            "artifact_id"
        ]

    def write_json(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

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

    def run_ok(self, *arguments):
        result = self.invoke(*arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_correlate_accepted_events_and_preserve_source_evidence(self):
        identifier = self.run_ok(
            "correlate", self.validated, "--config", str(self.correlation)
        )["artifact_id"]
        header = self.run_ok("inspect", identifier)
        self.assertEqual(
            (header["kind"], header["parent_id"]), ("correlated", self.validated)
        )
        events = self.run_ok("events", identifier)["events"]
        self.assertEqual(len(events), 1)
        group = events[0]["value"]
        self.assertEqual(group["entity"], "node")
        self.assertEqual(group["count"], 2)
        self.assertEqual(group["source_lines"], [1, 2])
        self.assertEqual(group["severity_counts"], {"error": 1, "info": 1})
        report = self.run_ok("correlation-report", identifier)
        self.assertEqual(
            (
                report["group_count"],
                report["accepted_events"],
                report["quarantined_events"],
            ),
            (1, 2, 1),
        )
        self.assertTrue(self.run_ok("replay-correlation", identifier)["matched"])


if __name__ == "__main__":
    unittest.main()

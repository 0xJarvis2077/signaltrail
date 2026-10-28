"""Stage-five contract: evaluate alerts over correlated event groups."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class AlertCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "case.sqlite3"
        source = self.root / "events.jsonl"
        source.write_text(
            '{"time":"2026-10-28T00:00:01Z","level":"error","host":"node"}\n'
            '{"time":"2026-10-28T00:00:50Z","level":"error","host":"node"}\n',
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
        self.alerts = self.write_json(
            "alerts.json",
            {
                "version": 1,
                "rules": [
                    {
                        "id": "two-errors",
                        "severity": "error",
                        "min_count": 2,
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
        self.correlated = self.run_ok(
            "correlate", validated, "--config", str(correlation)
        )["artifact_id"]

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

    def test_alerts_keep_correlation_and_rule_evidence(self):
        identifier = self.run_ok(
            "alert", self.correlated, "--config", str(self.alerts)
        )["artifact_id"]
        header = self.run_ok("inspect", identifier)
        self.assertEqual(
            (header["kind"], header["parent_id"]), ("alerted", self.correlated)
        )
        group = self.run_ok("events", identifier)["events"][0]["value"]
        self.assertEqual(group["group"]["source_lines"], [1, 2])
        self.assertEqual(group["alerts"][0]["rule_id"], "two-errors")
        self.assertEqual(group["alerts"][0]["observed"], 2)
        report = self.run_ok("alert-report", identifier)
        self.assertEqual(
            (
                report["group_count"],
                report["alert_count"],
                report["groups_with_alerts"],
            ),
            (1, 1, 1),
        )
        self.assertTrue(self.run_ok("replay-alerts", identifier)["matched"])


if __name__ == "__main__":
    unittest.main()

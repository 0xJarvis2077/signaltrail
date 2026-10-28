"""Stage-three contract: validate normalized events without losing lineage."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class QualityCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "case.sqlite3"
        source = self.root / "events.jsonl"
        source.write_text(
            '{"time":"2026-10-28T00:00:00Z","level":"info","host":"node","msg":"start"}\n'
            '{"time":"2026-10-28T00:00:00Z","level":"info","host":"node","msg":"repeat"}\n'
            '{"time":"broken","level":"info","host":"other","msg":"bad"}\n',
            encoding="utf-8",
        )
        mapping = self.root / "mapping.json"
        mapping.write_text(
            json.dumps(
                {
                    "version": 1,
                    "timestamp": "/time",
                    "severity": "/level",
                    "entity": "/host",
                    "message": "/msg",
                    "severity_map": {"info": "info"},
                    "on_error": "quarantine",
                }
            ),
            encoding="utf-8",
        )
        self.rules = self.root / "rules.json"
        self.rules.write_text(
            json.dumps(
                {
                    "version": 1,
                    "rules": [
                        {"id": "entity-required", "op": "required", "field": "entity"},
                        {
                            "id": "unique-event",
                            "op": "unique",
                            "fields": ["timestamp", "entity"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        raw = self.invoke("ingest", str(source), "--format", "jsonl")
        self.assertEqual(raw.returncode, 0, raw.stderr)
        raw_id = json.loads(raw.stdout)["artifact_id"]
        normalized = self.invoke("normalize", raw_id, "--config", str(mapping))
        self.assertEqual(normalized.returncode, 0, normalized.stderr)
        self.normalized_id = json.loads(normalized.stdout)["artifact_id"]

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

    def test_validate_quarantines_errors_and_keeps_source_lineage(self):
        result = self.invoke(
            "validate", self.normalized_id, "--config", str(self.rules)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        identifier = json.loads(result.stdout)["artifact_id"]
        header = json.loads(self.invoke("inspect", identifier).stdout)
        self.assertEqual(header["kind"], "validated")
        self.assertEqual(header["parent_id"], self.normalized_id)
        rows = json.loads(self.invoke("events", identifier).stdout)["events"]
        self.assertEqual([row["line"] for row in rows], [1, 2, 3])
        self.assertEqual(
            [row["value"]["status"] for row in rows],
            ["accepted", "quarantined", "quarantined"],
        )
        self.assertTrue(
            any(v["rule_id"] == "unique-event" for v in rows[1]["value"]["violations"])
        )
        self.assertTrue(
            any(v["rule_id"] == "normalization" for v in rows[2]["value"]["violations"])
        )
        report = self.invoke("quality-report", identifier)
        self.assertEqual(report.returncode, 0, report.stderr)
        summary = json.loads(report.stdout)
        self.assertEqual(
            (summary["event_count"], summary["accepted"], summary["quarantined"]),
            (3, 1, 2),
        )


if __name__ == "__main__":
    unittest.main()

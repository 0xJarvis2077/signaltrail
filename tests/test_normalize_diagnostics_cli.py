"""Exercise read-only recipe diagnostics through the public CLI."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class NormalizeDiagnosticsCliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root / "catalog.sqlite3"
        self.left_path = self.root / "left.json"
        self.right_path = self.root / "right.json"
        self.left = {
            "version": 1,
            "timestamp": "/time",
            "severity": "/level",
            "entity": "/host",
            "message": "/message",
            "severity_map": {"info": "info"},
            "on_error": "fail",
        }
        self.right = {
            **self.left,
            "severity_map": {"info": "info", "warn": "warning"},
            "on_error": "quarantine",
        }
        self.left_path.write_text(json.dumps(self.left), encoding="utf-8")
        self.right_path.write_text(json.dumps(self.right), encoding="utf-8")
        source = self.root / "source.jsonl"
        rows = [
            {
                "time": "2026-01-01T00:00:00Z",
                "level": "WARN",
                "host": "secret-host-1",
                "message": "secret-text-1",
            },
            {
                "time": "2026-01-02T00:00:00Z",
                "level": "WARN",
                "host": "secret-host-2",
                "message": "secret-text-2",
            },
            {
                "time": "invalid-private-time",
                "level": "info",
                "host": "secret-host-3",
                "message": "secret-text-3",
            },
        ]
        source.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        self.raw_id = self.success("ingest", str(source), "--format", "jsonl")[
            "artifact_id"
        ]

    def run_cli(self, *args):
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
            text=True,
            check=False,
        )

    def success(self, *args):
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def artifact_ids(self):
        return [item["id"] for item in self.success("list")["artifacts"]]

    def assert_private_values_absent(self, response):
        text = json.dumps(response)
        for private in (
            "secret-host-1",
            "secret-host-2",
            "secret-text-1",
            "secret-text-3",
            "invalid-private-time",
        ):
            self.assertNotIn(private, text)

    def test_preview_counts_all_events_with_bounded_samples_and_no_writes(self):
        before = self.artifact_ids()
        report = self.success(
            "normalize-preview",
            self.raw_id,
            "--config",
            str(self.left_path),
            "--sample-limit",
            "1",
        )
        self.assertEqual(report["raw_id"], self.raw_id)
        self.assertEqual(report["config"], self.left)
        self.assertEqual(
            (report["total"], report["accepted"], report["with_issues"]), (3, 0, 3)
        )
        self.assertEqual(
            report["issue_counts"],
            {
                "severity": {"unknown_severity": 2},
                "timestamp": {"invalid_timestamp": 1},
            },
        )
        self.assertEqual(
            report["samples"],
            [
                {
                    "line": 1,
                    "issues": [{"field": "severity", "code": "unknown_severity"}],
                }
            ],
        )
        self.assertTrue(report["samples_truncated"])
        self.assert_private_values_absent(report)
        self.assertEqual(self.artifact_ids(), before)

    def test_compare_identifies_changed_recipes_without_event_values_or_writes(self):
        before = self.artifact_ids()
        report = self.success(
            "normalize-compare",
            self.raw_id,
            "--left",
            str(self.left_path),
            "--right",
            str(self.right_path),
            "--sample-limit",
            "1",
        )
        self.assertEqual(report["raw_id"], self.raw_id)
        self.assertEqual(
            (
                report["event_count"],
                report["changed_events"],
                report["improved_events"],
            ),
            (3, 2, 2),
        )
        self.assertEqual(
            (report["left_events_with_issues"], report["right_events_with_issues"]),
            (3, 1),
        )
        self.assertEqual(report["fields"]["severity"]["improved"], 2)
        self.assertEqual(
            report["samples"],
            [
                {
                    "line": 1,
                    "fields": ["severity"],
                    "improved": ["severity"],
                    "worsened": [],
                }
            ],
        )
        self.assertEqual(report["omitted_samples"], 1)
        self.assert_private_values_absent(report)
        self.assertEqual(self.artifact_ids(), before)

    def test_failures_reject_bad_config_limit_missing_and_wrong_artifact_without_writes(
        self,
    ):
        normalized = self.success(
            "normalize", self.raw_id, "--config", str(self.right_path)
        )["artifact_id"]
        bad_config = self.root / "bad.json"
        bad_config.write_text('{"version":1,"version":1}', encoding="utf-8")
        before = self.artifact_ids()
        for command in (
            ("normalize-preview", self.raw_id, "--config", str(bad_config)),
            (
                "normalize-preview",
                self.raw_id,
                "--config",
                str(self.left_path),
                "--sample-limit",
                "1001",
            ),
            ("normalize-preview", "0" * 64, "--config", str(self.left_path)),
            ("normalize-preview", normalized, "--config", str(self.left_path)),
            (
                "normalize-compare",
                self.raw_id,
                "--left",
                str(self.left_path),
                "--right",
                str(bad_config),
            ),
            (
                "normalize-compare",
                normalized,
                "--left",
                str(self.left_path),
                "--right",
                str(self.right_path),
            ),
            (
                "normalize-compare",
                self.raw_id,
                "--left",
                str(self.left_path),
                "--right",
                str(self.right_path),
                "--sample-limit",
                "-1",
            ),
        ):
            with self.subTest(command=command):
                result = self.run_cli(*command)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertTrue(json.loads(result.stderr)["error"])
                self.assert_private_values_absent(result.stderr)
                self.assertEqual(self.artifact_ids(), before)


if __name__ == "__main__":
    unittest.main()

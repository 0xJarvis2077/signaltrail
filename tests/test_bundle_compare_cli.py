"""Acceptance: compare independently delivered investigations offline."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class BundleCompareCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.database = self.root / "workspace.sqlite3"
        self.mapping = self.config(
            "mapping",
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
        self.quality = self.config(
            "quality",
            {
                "version": 1,
                "rules": [
                    {"id": "entity", "op": "required", "field": "entity"},
                ],
            },
        )
        self.windows = self.config("windows", {"version": 1, "window_seconds": 60})
        self.rules = self.config(
            "alerts",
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
        self.left = self.bundle("left", 1)
        self.right = self.bundle("right", 2)

    def config(self, name, data):
        path = self.root / f"{name}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def invoke(self, *args, db=None):
        return subprocess.run(
            [
                sys.executable,
                "-S",
                "-m",
                "signaltrail",
                "--db",
                str(db or self.database),
                *args,
            ],
            text=True,
            capture_output=True,
            check=False,
        )

    def run_ok(self, *args, db=None):
        result = self.invoke(*args, db=db)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def bundle(self, name, count):
        source = self.root / f"{name}.jsonl"
        source.write_text(
            "".join(
                json.dumps(
                    {
                        "time": f"2026-10-28T00:0{i}:01Z",
                        "level": "error",
                        "host": "private-host",
                    }
                )
                + "\n"
                for i in range(count)
            ),
            encoding="utf-8",
        )
        raw = self.run_ok("ingest", str(source), "--format", "jsonl")["artifact_id"]
        normalized = self.run_ok("normalize", raw, "--config", str(self.mapping))[
            "artifact_id"
        ]
        validated = self.run_ok("validate", normalized, "--config", str(self.quality))[
            "artifact_id"
        ]
        groups = self.run_ok("correlate", validated, "--config", str(self.windows))[
            "artifact_id"
        ]
        alerts = self.run_ok("alert", groups, "--config", str(self.rules))[
            "artifact_id"
        ]
        bundle = self.root / f"{name}.zip"
        self.run_ok("export-bundle", alerts, str(bundle))
        return bundle

    def test_compare_series_requires_a_digest_for_each_bundle(self):
        left_sha = hashlib.sha256(self.left.read_bytes()).hexdigest()
        right_sha = hashlib.sha256(self.right.read_bytes()).hexdigest()
        receiver_db = self.root / "series-no-workspace.sqlite3"
        data = self.run_ok(
            "compare-series",
            str(self.left),
            str(self.right),
            str(self.left),
            "--sha256",
            left_sha,
            "--sha256",
            right_sha,
            "--sha256",
            left_sha,
            db=receiver_db,
        )
        self.assertEqual(len(data["bundles"]), 3)
        self.assertEqual(len(data["comparisons"]), 2)
        self.assertEqual(data["comparisons"][0]["deltas"]["alerted"]["alert_count"], 1)
        self.assertEqual(data["comparisons"][1]["deltas"]["alerted"]["alert_count"], -1)
        self.assertNotIn("private-host", json.dumps(data))
        self.assertFalse(receiver_db.exists())
        partial = self.invoke(
            "compare-series",
            str(self.left),
            str(self.right),
            "--sha256",
            left_sha,
            db=receiver_db,
        )
        self.assertNotEqual(partial.returncode, 0)
        self.assertEqual(partial.stdout, "")
        self.assertFalse(receiver_db.exists())

    def test_compare_and_verify_receipt_without_workspace(self):
        left_sha = hashlib.sha256(self.left.read_bytes()).hexdigest()
        right_sha = hashlib.sha256(self.right.read_bytes()).hexdigest()
        receiver_db = self.root / "must-not-exist.sqlite3"
        self.database.unlink()
        result = self.run_ok(
            "compare-bundles",
            str(self.left),
            str(self.right),
            "--left-sha256",
            left_sha,
            "--right-sha256",
            right_sha,
            db=receiver_db,
        )
        self.assertEqual(result["left"]["bundle_sha256"], left_sha)
        self.assertEqual(result["right"]["bundle_sha256"], right_sha)
        self.assertEqual(result["deltas"]["alerted"]["alert_count"], 1)
        self.assertTrue(result["recipe_compatibility"]["alerted"])
        self.assertNotIn("private-host", json.dumps(result))
        self.assertFalse(receiver_db.exists())
        receipt = self.root / "comparison.json"
        receipt.write_text(json.dumps(result), encoding="utf-8")
        verified = self.run_ok(
            "verify-comparison",
            str(self.left),
            str(self.right),
            str(receipt),
            "--left-sha256",
            left_sha,
            "--right-sha256",
            right_sha,
            db=receiver_db,
        )
        self.assertTrue(verified["verified"])
        self.assertFalse(receiver_db.exists())
        result["deltas"]["alerted"]["alert_count"] = 42
        receipt.write_text(json.dumps(result), encoding="utf-8")
        self.assertNotEqual(
            self.invoke(
                "verify-comparison",
                str(self.left),
                str(self.right),
                str(receipt),
                db=receiver_db,
            ).returncode,
            0,
        )


if __name__ == "__main__":
    unittest.main()

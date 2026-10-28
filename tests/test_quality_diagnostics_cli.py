"""End-to-end quality diagnostics through the public command line."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


class QualityDiagnosticsCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "case.sqlite3"
        source = self.root / "source.jsonl"
        source.write_text(
            "\n".join(
                json.dumps(item)
                for item in [
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "info",
                        "host": "private-host",
                        "message": "private-value",
                    },
                    {
                        "time": "2026-01-01T00:01:00Z",
                        "level": "info",
                        "host": "private-host",
                        "message": "private-value-is-long-enough",
                    },
                    {
                        "time": "2026-01-01T00:02:00Z",
                        "level": "info",
                        "host": "",
                        "message": "private-value-is-long-enough",
                    },
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        self.mapping = self.write_json(
            "mapping.json",
            {
                "version": 1,
                "timestamp": "/time",
                "severity": "/level",
                "entity": "/host",
                "message": "/message",
                "severity_map": {"info": "info"},
                "on_error": "quarantine",
            },
        )
        self.left = self.write_json(
            "left.json",
            {
                "version": 1,
                "rules": [
                    {"id": "required", "op": "required", "field": "entity"},
                    {"id": "unique", "op": "unique", "fields": ["entity"]},
                ],
            },
        )
        self.right = self.write_json(
            "right.json",
            {
                "version": 1,
                "rules": [
                    {"id": "required", "op": "required", "field": "entity"},
                    {"id": "unique", "op": "unique", "fields": ["entity", "timestamp"]},
                    {
                        "id": "message_len",
                        "op": "length",
                        "field": "message",
                        "min": 20,
                        "max": 100,
                    },
                ],
            },
        )
        self.raw = self.success("ingest", str(source), "--format", "jsonl")[
            "artifact_id"
        ]
        self.normalized = self.success(
            "normalize", self.raw, "--config", str(self.mapping)
        )["artifact_id"]

    def write_json(self, name: str, value: dict) -> Path:
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def invoke(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-S", "-m", "signaltrail", "--db", str(self.db), *args],
            text=True,
            capture_output=True,
            check=False,
        )

    def success(self, *args: str) -> dict:
        result = self.invoke(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def failure(self, *args: str) -> str:
        result = self.invoke(*args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        return json.loads(result.stderr)["error"]

    def ids(self) -> list[str]:
        return [entry["id"] for entry in self.success("list")["artifacts"]]

    def test_preview_report_and_replay_agree_with_quarantine_records(self) -> None:
        before = self.ids()
        preview = self.success(
            "quality-preview",
            self.normalized,
            "--config",
            str(self.left),
            "--sample-limit",
            "1",
        )
        self.assertEqual(self.ids(), before)
        self.assertEqual(
            (preview["event_count"], preview["accepted"], preview["quarantined"]),
            (3, 1, 2),
        )
        self.assertEqual(preview["sample_lines"], [2])
        self.assertEqual(preview["omitted_samples"], 1)
        validated = self.success(
            "validate", self.normalized, "--config", str(self.left)
        )["artifact_id"]
        rows = self.success("events", validated)["events"]
        self.assertEqual([row["line"] for row in rows], [1, 2, 3])
        self.assertEqual(
            [row["value"]["status"] for row in rows],
            ["accepted", "quarantined", "quarantined"],
        )
        self.assertIn(
            "duplicate", [item["code"] for item in rows[1]["value"]["violations"]]
        )
        report = self.success("quality-report", validated, "--sample-limit", "1")
        self.assertEqual(report.pop("validated_id"), validated)
        self.assertEqual(report, preview)
        replay = self.success("replay-validation", validated)
        self.assertTrue(replay["matched"])
        self.assertEqual(replay["replayed_id"], validated)
        self.assertEqual(replay["normalized_id"], self.normalized)
        self.assertEqual(len(self.ids()), len(before) + 1)
        for output in (preview, report, replay):
            self.assertNotIn("private-", json.dumps(output))

    def test_bad_config_wrong_parent_and_sample_limit_fail_without_publication(
        self,
    ) -> None:
        before = self.ids()
        invalid = self.write_json("invalid.json", {"version": 1, "rules": []})
        for command in ("validate", "quality-preview"):
            self.assertIn(
                "rules",
                self.failure(command, self.normalized, "--config", str(invalid)),
            )
        self.assertIn(
            "normalized", self.failure("validate", self.raw, "--config", str(self.left))
        )
        for limit in ("-1", "1001"):
            error = self.failure(
                "quality-preview",
                self.normalized,
                "--config",
                str(self.left),
                "--sample-limit",
                limit,
            )
            self.assertIn("sample_limit", error)
            self.assertNotIn("private-", error)
        self.assertEqual(self.ids(), before)

    def test_compare_both_recipes_with_improvements_and_regressions(self) -> None:
        before = self.ids()
        result = self.success(
            "quality-compare",
            self.normalized,
            "--left",
            str(self.left),
            "--right",
            str(self.right),
            "--sample-limit",
            "1",
        )
        self.assertEqual(result["normalized_id"], self.normalized)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(
            (result["improved"], result["worsened"], result["unchanged"]), (1, 1, 1)
        )
        self.assertEqual(
            (result["left"]["accepted"], result["left"]["quarantined"]), (1, 2)
        )
        self.assertEqual(
            (result["right"]["accepted"], result["right"]["quarantined"]), (1, 2)
        )
        self.assertEqual(result["samples"], [{"line": 1, "change": "worsened"}])
        self.assertEqual(result["omitted_samples"], 1)
        self.assertNotIn("private-", json.dumps(result))
        self.assertEqual(self.ids(), before)

    def test_compare_rejects_bad_config_type_and_sample_without_writes(self) -> None:
        before = self.ids()
        invalid = self.write_json("invalid-compare.json", {"version": 1, "rules": []})
        error = self.failure(
            "quality-compare",
            self.normalized,
            "--left",
            str(self.left),
            "--right",
            str(invalid),
        )
        self.assertIn("rules", error)
        error = self.failure(
            "quality-compare",
            self.raw,
            "--left",
            str(self.left),
            "--right",
            str(self.right),
        )
        self.assertIn("normalized", error)
        error = self.failure(
            "quality-compare",
            self.normalized,
            "--left",
            str(self.left),
            "--right",
            str(self.right),
            "--sample-limit",
            "1001",
        )
        self.assertIn("sample_limit", error)
        self.assertNotIn("private-", error)
        self.assertEqual(self.ids(), before)

    def test_report_rejects_wrong_kind_and_invalid_limit(self) -> None:
        before = self.ids()
        self.assertIn("validated", self.failure("quality-report", self.normalized))
        validated = self.success(
            "validate", self.normalized, "--config", str(self.left)
        )["artifact_id"]
        after_validation = self.ids()
        self.assertEqual(len(after_validation), len(before) + 1)
        for limit in ("-1", "1001"):
            self.assertIn(
                "sample_limit",
                self.failure("quality-report", validated, "--sample-limit", limit),
            )
        self.assertEqual(self.ids(), after_validation)

    def test_tampered_quality_records_fail_report_and_replay(self) -> None:
        validated = self.success(
            "validate", self.normalized, "--config", str(self.left)
        )["artifact_id"]
        before = self.ids()
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=? AND position=0",
                (validated,),
            )
        for command in ("quality-report", "replay-validation"):
            with self.subTest(command=command):
                error = self.failure(command, validated)
                self.assertIn("integrity", error.lower())
                self.assertNotIn("private-", error)
        self.assertEqual(self.ids(), before)


if __name__ == "__main__":
    unittest.main()

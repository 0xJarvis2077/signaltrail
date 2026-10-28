"""End-to-end alert preview, report, replay and failure boundaries."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path

from signaltrail.storage import Storage


class AlertDiagnosticsCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "case.sqlite"
        source = self.root / "events.jsonl"
        records = [
            {
                "time": "2026-01-01T00:00:05Z",
                "level": "error",
                "host": "private-host",
                "message": "private-message",
            },
            {
                "time": "2026-01-01T00:00:30Z",
                "level": "error",
                "host": "private-host",
                "message": "private-message",
            },
            {
                "time": "2026-01-01T00:01:05Z",
                "level": "error",
                "host": "private-other",
                "message": "private-message",
            },
            {
                "time": "2026-01-01T00:01:15Z",
                "level": "info",
                "host": "private-other",
                "message": "private-message",
            },
            {
                "time": "2026-01-01T00:02:00Z",
                "level": "info",
                "host": "",
                "message": "private-message",
            },
        ]
        source.write_text(
            "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
        )
        mapping = self.write_json(
            "mapping.json",
            {
                "version": 1,
                "timestamp": "/time",
                "severity": "/level",
                "entity": "/host",
                "message": "/message",
                "severity_map": {"error": "error", "info": "info"},
                "on_error": "quarantine",
            },
        )
        quality = self.write_json(
            "quality.json",
            {
                "version": 1,
                "rules": [
                    {"id": "host-required", "op": "required", "field": "entity"},
                ],
            },
        )
        correlation = self.write_json(
            "correlation.json", {"version": 1, "window_seconds": 60}
        )
        self.left_recipe = {
            "version": 1,
            "rules": [
                {
                    "id": "spike",
                    "severity": "error",
                    "min_count": 2,
                    "level": "critical",
                },
                {
                    "id": "info-peak",
                    "severity": "info",
                    "min_count": 1,
                    "level": "warning",
                },
            ],
        }
        self.left = self.write_json("left.json", self.left_recipe)
        self.right = self.write_json(
            "right.json",
            {
                "version": 1,
                "rules": [
                    {
                        "id": "spike",
                        "severity": "error",
                        "min_count": 1,
                        "level": "critical",
                    },
                ],
            },
        )
        self.raw = self.success("ingest", str(source), "--format", "jsonl")[
            "artifact_id"
        ]
        self.normalized = self.success("normalize", self.raw, "--config", str(mapping))[
            "artifact_id"
        ]
        self.validated = self.success(
            "validate", self.normalized, "--config", str(quality)
        )["artifact_id"]
        self.correlated = self.success(
            "correlate", self.validated, "--config", str(correlation)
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

    def test_preview_report_replay_and_idempotency(self) -> None:
        before = self.ids()
        preview = self.success(
            "alert-preview",
            self.correlated,
            "--config",
            str(self.left),
            "--sample-limit",
            "1",
        )
        self.assertEqual(self.ids(), before)
        self.assertEqual(
            (
                preview["group_count"],
                preview["alert_count"],
                preview["groups_with_alerts"],
            ),
            (2, 2, 2),
        )
        self.assertEqual(preview["by_rule"], {"info-peak": 1, "spike": 1})
        self.assertEqual(preview["by_level"], {"critical": 1, "warning": 1})
        self.assertEqual(preview["samples"], [{"line": 1, "rule_id": "spike"}])
        self.assertEqual(preview["omitted_samples"], 1)
        alerted = self.success("alert", self.correlated, "--config", str(self.left))[
            "artifact_id"
        ]
        self.assertEqual(
            self.success("alert", self.correlated, "--config", str(self.left))[
                "artifact_id"
            ],
            alerted,
        )
        after = self.ids()
        self.assertEqual(len(after), len(before) + 1)
        report = self.success("alert-report", alerted, "--sample-limit", "1")
        self.assertEqual(report.pop("alerted_id"), alerted)
        self.assertEqual(report, preview)
        replay = self.success("replay-alerts", alerted)
        self.assertTrue(replay["matched"])
        self.assertEqual(replay["replayed_id"], alerted)
        self.assertEqual(self.ids(), after)
        for item in (preview, report, replay):
            encoded = json.dumps(item)
            for sensitive in ("private-", "observed", "threshold"):
                self.assertNotIn(sensitive, encoded)

    def test_invalid_config_parent_and_sample_limit_do_not_write(self) -> None:
        before = self.ids()
        invalid = self.write_json("invalid.json", {"version": 1, "rules": []})
        for command in ("alert", "alert-preview"):
            self.assertTrue(
                self.failure(command, self.correlated, "--config", str(invalid))
            )
        self.assertIn(
            "correlated",
            self.failure("alert", self.validated, "--config", str(self.left)),
        )
        self.assertIn("alerted", self.failure("alert-report", self.correlated))
        for limit in ("-1", "1001"):
            error = self.failure(
                "alert-preview",
                self.correlated,
                "--config",
                str(self.left),
                "--sample-limit",
                limit,
            )
            self.assertIn("sample_limit", error)
            self.assertNotIn("private-", error)
        self.assertEqual(self.ids(), before)

    def test_hash_valid_semantic_forgery_fails_report_and_replay(self) -> None:
        alerted = self.success("alert", self.correlated, "--config", str(self.left))[
            "artifact_id"
        ]
        with Storage(self.db) as store:
            rows = deepcopy(list(store.iterate(alerted, "alerted")))
            rows[0][1]["alerts"][0]["observed"] = True
            forged = store.store(
                "alerted",
                self.correlated,
                {"alert_version": 1, "config": self.left_recipe},
                rows,
            )
            store.verify(forged, "alerted")
        before = self.ids()
        error = self.failure("alert-report", forged)
        self.assertIn("do not match", error)
        self.assertNotIn("private-", error)
        replay = self.invoke("replay-alerts", forged)
        self.assertNotEqual(replay.returncode, 0)
        self.assertFalse(json.loads(replay.stdout)["matched"])
        self.assertNotIn("private-", replay.stdout)
        self.assertEqual(self.ids(), before)

    def test_changed_parent_or_output_is_rejected(self) -> None:
        alerted = self.success("alert", self.correlated, "--config", str(self.left))[
            "artifact_id"
        ]
        before = self.ids()
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=? AND position=0",
                (self.correlated,),
            )
        for command, identifier in (
            ("alert-preview", self.correlated),
            ("alert-report", alerted),
            ("replay-alerts", alerted),
        ):
            arguments = [command, identifier]
            if command == "alert-preview":
                arguments.extend(["--config", str(self.left)])
            with self.subTest(command=command):
                error = self.failure(*arguments)
                self.assertIn("integrity", error.lower())
                self.assertNotIn("private-", error)
        self.assertEqual(self.ids(), before)

    def test_compare_alerts_added_removed_changed_without_publication(self) -> None:
        before = self.ids()
        result = self.success(
            "alert-compare",
            self.correlated,
            "--left",
            str(self.left),
            "--right",
            str(self.right),
            "--sample-limit",
            "1",
        )
        self.assertEqual(result["correlated_id"], self.correlated)
        self.assertEqual(result["group_count"], 2)
        self.assertEqual(
            (result["left"]["alert_count"], result["right"]["alert_count"]), (2, 2)
        )
        self.assertEqual(
            (
                result["added_alerts"],
                result["removed_alerts"],
                result["changed_alerts"],
                result["unchanged_alerts"],
            ),
            (1, 1, 1, 0),
        )
        self.assertEqual((result["changed_groups"], result["unchanged_groups"]), (2, 0))
        self.assertEqual(
            result["samples"],
            [{"line": 1, "added": [], "removed": [], "changed": ["spike"]}],
        )
        self.assertEqual(result["omitted_samples"], 1)
        for sensitive in ("private-", "observed", "threshold"):
            self.assertNotIn(sensitive, json.dumps(result))
        self.assertEqual(self.ids(), before)

    def test_compare_invalid_parent_recipe_and_limit_do_not_write(self) -> None:
        before = self.ids()
        invalid = self.write_json("invalid-compare.json", {"version": 1, "rules": []})
        self.assertTrue(
            self.failure(
                "alert-compare",
                self.correlated,
                "--left",
                str(self.left),
                "--right",
                str(invalid),
            )
        )
        error = self.failure(
            "alert-compare",
            self.validated,
            "--left",
            str(self.left),
            "--right",
            str(self.right),
        )
        self.assertIn("correlated", error)
        error = self.failure(
            "alert-compare",
            self.correlated,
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


if __name__ == "__main__":
    unittest.main()

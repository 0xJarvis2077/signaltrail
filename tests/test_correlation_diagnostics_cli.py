"""End-to-end correlation diagnostics through the command-line interface."""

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


class CorrelationDiagnosticsCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "case.sqlite"
        self.source = self.root / "events.jsonl"
        records = [
            {
                "time": "2026-01-01T00:00:05Z",
                "level": "info",
                "host": "private-host",
                "message": "private-message",
            },
            {
                "time": "2026-01-01T00:00:35Z",
                "level": "error",
                "host": "private-host",
                "message": "private-message",
            },
            {
                "time": "2026-01-01T00:01:25Z",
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
        self.source.write_text(
            "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
        )
        self.mapping = self.write_json(
            "mapping.json",
            {
                "version": 1,
                "timestamp": "/time",
                "severity": "/level",
                "entity": "/host",
                "message": "/message",
                "severity_map": {"info": "info", "error": "error"},
                "on_error": "quarantine",
            },
        )
        self.quality = self.write_json(
            "quality.json",
            {
                "version": 1,
                "rules": [{"id": "host-required", "op": "required", "field": "entity"}],
            },
        )
        self.left = self.write_json("left.json", {"version": 1, "window_seconds": 60})
        self.right = self.write_json("right.json", {"version": 1, "window_seconds": 30})
        self.raw = self.success("ingest", str(self.source), "--format", "jsonl")[
            "artifact_id"
        ]
        self.normalized = self.success(
            "normalize", self.raw, "--config", str(self.mapping)
        )["artifact_id"]
        self.validated = self.success(
            "validate", self.normalized, "--config", str(self.quality)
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

    def test_preview_report_replay_and_idempotent_publication(self) -> None:
        before = self.ids()
        preview = self.success(
            "correlation-preview",
            self.validated,
            "--config",
            str(self.left),
            "--sample-limit",
            "1",
        )
        self.assertEqual(self.ids(), before)
        self.assertEqual(
            (
                preview["input_events"],
                preview["accepted_events"],
                preview["quarantined_events"],
            ),
            (4, 3, 1),
        )
        self.assertEqual((preview["group_count"], preview["window_count"]), (2, 2))
        self.assertEqual(preview["severity_counts"], {"error": 1, "info": 2})
        self.assertEqual(preview["sample_lines"], [1])
        self.assertEqual(preview["omitted_samples"], 1)
        correlated = self.success(
            "correlate", self.validated, "--config", str(self.left)
        )["artifact_id"]
        self.assertEqual(
            self.success("correlate", self.validated, "--config", str(self.left))[
                "artifact_id"
            ],
            correlated,
        )
        after = self.ids()
        self.assertEqual(len(after), len(before) + 1)
        report = self.success("correlation-report", correlated, "--sample-limit", "1")
        self.assertEqual(report.pop("correlated_id"), correlated)
        self.assertEqual(report, preview)
        replay = self.success("replay-correlation", correlated)
        self.assertTrue(replay["matched"])
        self.assertEqual(replay["replayed_id"], correlated)
        self.assertEqual(replay["validated_id"], self.validated)
        self.assertEqual(self.ids(), after)
        for result in (preview, report, replay):
            self.assertNotIn("private-", json.dumps(result))

    def test_invalid_config_parent_and_sample_limit_do_not_write(self) -> None:
        before = self.ids()
        invalid = self.write_json("invalid.json", {"version": 1, "window_seconds": 0})
        for command in ("correlate", "correlation-preview"):
            self.assertTrue(
                self.failure(command, self.validated, "--config", str(invalid))
            )
        self.assertIn(
            "validated",
            self.failure("correlate", self.normalized, "--config", str(self.left)),
        )
        self.assertIn("correlated", self.failure("correlation-report", self.validated))
        for value in ("-1", "1001"):
            error = self.failure(
                "correlation-preview",
                self.validated,
                "--config",
                str(self.left),
                "--sample-limit",
                value,
            )
            self.assertIn("sample_limit", error)
            self.assertNotIn("private-", error)
        self.assertEqual(self.ids(), before)

    def test_hash_valid_but_forged_groups_are_rejected(self) -> None:
        correlated = self.success(
            "correlate", self.validated, "--config", str(self.left)
        )["artifact_id"]
        with Storage(self.db) as store:
            groups = deepcopy(list(store.iterate(correlated, "correlated")))
            groups[0][1]["count"] = 777
            forged = store.store(
                "correlated",
                self.validated,
                {
                    "correlation_version": 1,
                    "config": {"version": 1, "window_seconds": 60},
                },
                groups,
            )
            store.verify(forged, "correlated")
        before = self.ids()
        error = self.failure("correlation-report", forged)
        self.assertIn("do not match", error)
        self.assertNotIn("private-", error)
        replay = self.invoke("replay-correlation", forged)
        self.assertNotEqual(replay.returncode, 0)
        replay_result = json.loads(replay.stdout)
        self.assertFalse(replay_result["matched"])
        self.assertNotIn("private-", replay.stdout)
        self.assertEqual(self.ids(), before)

    def test_changed_storage_is_rejected_by_report_and_replay(self) -> None:
        correlated = self.success(
            "correlate", self.validated, "--config", str(self.left)
        )["artifact_id"]
        before = self.ids()
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=? AND position=0",
                (correlated,),
            )
        for command in ("correlation-report", "replay-correlation"):
            with self.subTest(command=command):
                error = self.failure(command, correlated)
                self.assertIn("integrity", error.lower())
                self.assertNotIn("private-", error)
        self.assertEqual(self.ids(), before)

    def test_compare_window_splitting_without_publishing_or_leaking_values(
        self,
    ) -> None:
        before = self.ids()
        result = self.success(
            "correlation-compare",
            self.validated,
            "--left",
            str(self.left),
            "--right",
            str(self.right),
            "--sample-limit",
            "1",
        )
        self.assertEqual(result["validated_id"], self.validated)
        self.assertEqual(
            (
                result["input_events"],
                result["accepted_events"],
                result["quarantined_events"],
            ),
            (4, 3, 1),
        )
        self.assertEqual(
            (result["left"]["group_count"], result["right"]["group_count"]), (2, 3)
        )
        self.assertEqual(
            (result["left"]["window_count"], result["right"]["window_count"]), (2, 3)
        )
        self.assertEqual((result["changed_events"], result["unchanged_events"]), (2, 1))
        self.assertEqual((result["split_events"], result["merged_events"]), (2, 0))
        self.assertEqual((result["split_groups"], result["merged_groups"]), (1, 0))
        self.assertEqual(
            result["samples"], [{"line": 1, "split": True, "merged": False}]
        )
        self.assertEqual(result["omitted_samples"], 1)
        self.assertNotIn("private-", json.dumps(result))
        self.assertEqual(self.ids(), before)

    def test_compare_rejects_wrong_parent_bad_config_and_limit_without_writes(
        self,
    ) -> None:
        before = self.ids()
        invalid = self.write_json(
            "bad-compare.json", {"version": 1, "window_seconds": 0}
        )
        self.assertTrue(
            self.failure(
                "correlation-compare",
                self.validated,
                "--left",
                str(self.left),
                "--right",
                str(invalid),
            )
        )
        error = self.failure(
            "correlation-compare",
            self.normalized,
            "--left",
            str(self.left),
            "--right",
            str(self.right),
        )
        self.assertIn("validated", error)
        error = self.failure(
            "correlation-compare",
            self.validated,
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

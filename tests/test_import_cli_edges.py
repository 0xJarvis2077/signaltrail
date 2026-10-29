"""End-to-end checks of ingest, introspection, and failure atomicity."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


class ImportCliEdgesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "workspace.sqlite3"

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-S", "-m", "signaltrail", "--db", str(self.db), *args],
            text=True,
            capture_output=True,
            check=False,
        )

    def success(self, *args: str) -> dict:
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def failure(self, *args: str) -> str:
        result = self.run_cli(*args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        return json.loads(result.stderr)["error"]

    def ingest(self, path: Path, kind: str = "jsonl") -> str:
        return self.success("ingest", str(path), "--format", kind)["artifact_id"]

    def test_csv_multiline_idempotency_events_and_profile(self) -> None:
        source = self.root / "events.csv"
        source.write_text(
            'when,host,message\n2026-01-01T01:00:00+01:00,001,"first\nsecond"\n'
            "2026-01-01T02:00:00Z,002,done\n",
            encoding="utf-8",
        )
        artifact = self.ingest(source, "csv")
        self.assertEqual(self.ingest(source, "csv"), artifact)
        self.assertEqual(len(self.success("list")["artifacts"]), 1)

        first = self.success("events", artifact, "--limit", "1")
        self.assertTrue(first["truncated"])
        self.assertEqual(
            first["events"],
            [
                {
                    "line": 2,
                    "value": {
                        "when": "2026-01-01T01:00:00+01:00",
                        "host": "001",
                        "message": "first\nsecond",
                    },
                }
            ],
        )
        all_events = self.success("events", artifact)
        self.assertEqual([event["line"] for event in all_events["events"]], [2, 4])
        self.assertFalse(all_events["truncated"])
        report = self.success("profile", artifact, "--timestamp-field", "/when")
        fields = {item["path"]: item for item in report["fields"]}
        self.assertEqual(report["event_count"], 2)
        self.assertEqual(fields["/host"]["types"], {"string": 2})
        self.assertEqual(report["timestamp"]["min_utc"], "2026-01-01T00:00:00.000000Z")
        self.assertEqual(report["timestamp"]["max_utc"], "2026-01-01T02:00:00.000000Z")
        self.assertNotIn("first", json.dumps(report))

    def test_profile_rejects_invalid_offset_minutes_without_publishing(self) -> None:
        source = self.root / "timestamps.jsonl"
        timestamps = (
            "2026-01-01T00:00:00+00:60",
            "2026-01-01T00:00:00-00:60",
            "2026-01-01T00:00:00+01:99",
            "2026-01-01T00:00:00-01:99",
            "2026-01-01T01:30:00+01:30",
            "2026-01-01T01:30:00-01:30",
        )
        source.write_text(
            "".join(json.dumps({"when": value}) + "\n" for value in timestamps),
            encoding="utf-8",
        )
        artifact = self.ingest(source)
        report = self.success("profile", artifact, "--timestamp-field", "/when")
        self.assertEqual(report["event_count"], len(timestamps))
        self.assertEqual(
            report["timestamp"],
            {
                "path": "/when",
                "valid": 2,
                "invalid": 4,
                "min_utc": "2026-01-01T00:00:00.000000Z",
                "max_utc": "2026-01-01T03:00:00.000000Z",
            },
        )
        self.assertEqual(
            [item["id"] for item in self.success("list")["artifacts"]], [artifact]
        )

    def test_profile_resolves_explicit_array_timestamp_without_expanding_fields(
        self,
    ) -> None:
        source = self.root / "array-events.jsonl"
        rows = [
            {"events": [{"when": "2026-01-01T10:00:00+09:00"}]},
            {"events": [{"when": "2026-01-01T02:00:00Z"}]},
            {"events": [{"when": "not-a-time"}]},
            {"events": [{"when": 42}]},
            {"events": [{"when": {"private-array-field": "private-value"}}]},
            {"events": [{"when": None}]},
            {"events": []},
            {"events": [{"other-private-key": "private-value"}]},
            {},
        ]
        source.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        artifact = self.ingest(source)
        report = self.success(
            "profile", artifact, "--timestamp-field", "/events/0/when"
        )
        self.assertEqual(report["event_count"], len(rows))
        self.assertEqual(
            report["timestamp"],
            {
                "path": "/events/0/when",
                "valid": 2,
                "invalid": 3,
                "min_utc": "2026-01-01T01:00:00.000000Z",
                "max_utc": "2026-01-01T02:00:00.000000Z",
            },
        )
        self.assertEqual([field["path"] for field in report["fields"]], ["/events"])
        self.assertNotIn("private", json.dumps(report))
        self.assertEqual(
            [item["id"] for item in self.success("list")["artifacts"]], [artifact]
        )

    def test_listing_pages_are_stable_and_do_not_repeat(self) -> None:
        ids = []
        for value in ("alpha", "beta", "gamma"):
            path = self.root / f"{value}.jsonl"
            path.write_text(json.dumps({"message": value}) + "\n", encoding="utf-8")
            ids.append(self.ingest(path))
        pages = []
        for offset in range(3):
            page = self.success("list", "--limit", "1", "--offset", str(offset))
            pages.extend(item["id"] for item in page["artifacts"])
        self.assertEqual(pages, sorted(ids))
        self.assertEqual(self.success("list", "--offset", "3")["artifacts"], [])

    def test_source_limit_failure_keeps_preexisting_artifacts(self) -> None:
        good = self.root / "good.jsonl"
        good.write_text('{"value": 1}\n', encoding="utf-8")
        artifact = self.ingest(good)
        oversized = self.root / "oversized.jsonl"
        oversized.write_text(
            '{"value":"' + "x" * (1024 * 1024) + '"}\n', encoding="utf-8"
        )
        self.assertIn(
            "max_line_bytes",
            self.failure("ingest", str(oversized), "--format", "jsonl"),
        )
        self.assertEqual(
            [item["id"] for item in self.success("list")["artifacts"]], [artifact]
        )
        self.assertTrue(self.success("verify", artifact)["valid"])

    def test_malformed_csv_never_publishes_partial_rows(self) -> None:
        source = self.root / "bad.csv"
        source.write_text("a,b\n1,2\n3\n", encoding="utf-8")
        self.assertIn(
            "field count", self.failure("ingest", str(source), "--format", "csv")
        )
        self.assertEqual(self.success("list")["artifacts"], [])
        with closing(sqlite3.connect(self.db)) as connection, connection:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM records").fetchone()[0], 0
            )

    def test_invalid_parameters_and_missing_source_return_errors(self) -> None:
        missing = self.root / "missing.jsonl"
        self.assertTrue(self.failure("ingest", str(missing), "--format", "jsonl"))
        self.assertIn("limit", self.failure("list", "--limit", "0"))
        self.assertIn("offset", self.failure("list", "--offset", "-1"))
        self.assertIn("ID", self.failure("inspect", "bad-id"))
        self.assertEqual(self.success("list")["artifacts"], [])

    def test_tampering_fails_closed_on_verify_read_profile_and_reimport(self) -> None:
        source = self.root / "input.jsonl"
        source.write_text('{"message":"original"}\n', encoding="utf-8")
        artifact = self.ingest(source)
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute(
                "UPDATE records SET value=? WHERE artifact_id=? AND position=0",
                ('{"message":"changed"}', artifact),
            )
        for command in ("verify", "events", "profile"):
            with self.subTest(command=command):
                self.assertIn("integrity", self.failure(command, artifact).lower())
        self.assertIn(
            "integrity",
            self.failure("ingest", str(source), "--format", "jsonl").lower(),
        )
        self.assertEqual(
            [item["id"] for item in self.success("list")["artifacts"]], [artifact]
        )


if __name__ == "__main__":
    unittest.main()

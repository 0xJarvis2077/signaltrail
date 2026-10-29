"""Source-line event pagination through the real command-line interface."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


class EventsPaginationCliTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = self.root / "workspace.sqlite3"

    def command(self, *args: str) -> subprocess.CompletedProcess[str]:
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
            text=True,
            capture_output=True,
            check=False,
        )

    def success(self, *args: str) -> dict:
        result = self.command(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def ingest(self, name: str, data: str, kind: str) -> str:
        source = self.root / name
        source.write_text(data, encoding="utf-8")
        return self.success("ingest", str(source), "--format", kind)["artifact_id"]

    def test_more_than_1000_events_paginate_without_gaps_or_duplicates(self) -> None:
        artifact = self.ingest(
            "events.jsonl",
            "".join(json.dumps({"index": i}) + "\n" for i in range(2001)),
            "jsonl",
        )
        cursor = 0
        pages = []
        while True:
            page = self.success("events", artifact, "--after-line", str(cursor))
            self.assertEqual(set(page), {"events", "truncated"})
            pages.append(page)
            if not page["truncated"]:
                break
            cursor = page["events"][-1]["line"]
        self.assertEqual([len(page["events"]) for page in pages], [1000, 1000, 1])
        lines = [event["line"] for page in pages for event in page["events"]]
        values = [event["value"]["index"] for page in pages for event in page["events"]]
        self.assertEqual(lines, list(range(1, 2002)))
        self.assertEqual(values, list(range(2001)))
        self.assertEqual(self.success("events", artifact), pages[0])
        self.assertEqual(
            self.success("events", artifact, "--after-line", "2001"),
            {"events": [], "truncated": False},
        )
        self.assertEqual(len(self.success("list")["artifacts"]), 1)

    def test_csv_multiline_source_lines_and_limits(self) -> None:
        artifact = self.ingest(
            "events.csv", 'name,message\nfirst,"a\nb"\nsecond,c\nthird,d\n', "csv"
        )
        first = self.success("events", artifact, "--limit", "1")
        self.assertEqual([event["line"] for event in first["events"]], [2])
        self.assertTrue(first["truncated"])
        second = self.success("events", artifact, "--limit", "1", "--after-line", "2")
        self.assertEqual([event["line"] for event in second["events"]], [4])
        self.assertTrue(second["truncated"])
        last = self.success("events", artifact, "--limit", "1", "--after-line", "4")
        self.assertEqual([event["line"] for event in last["events"]], [5])
        self.assertFalse(last["truncated"])
        self.assertEqual(
            self.success("events", artifact, "--after-line", "3", "--limit", "1"),
            second,
        )
        self.assertEqual(
            self.success("events", artifact, "--after-line", str(2**63 - 1)),
            {"events": [], "truncated": False},
        )

    def test_invalid_cursor_and_limit_do_not_return_events(self) -> None:
        artifact = self.ingest("one.jsonl", '{"v":1}\n', "jsonl")
        for extra in (
            ("--after-line", "-1"),
            ("--after-line", str(2**63)),
            ("--after-line", "abc"),
            ("--limit", "0"),
            ("--limit", "1001"),
        ):
            with self.subTest(extra=extra):
                result = self.command("events", artifact, *extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
        self.assertEqual(len(self.success("list")["artifacts"]), 1)

    def test_corrupt_record_before_cursor_rejects_the_whole_page(self) -> None:
        artifact = self.ingest("two.jsonl", '{"v":1}\n{"v":2}\n', "jsonl")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE records SET value=? WHERE artifact_id=? AND position=0",
                ('{"v":9}', artifact),
            )
        result = self.command("events", artifact, "--after-line", "1", "--limit", "1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("integrity", json.loads(result.stderr)["error"].lower())
        self.assertEqual(len(self.success("list")["artifacts"]), 1)


if __name__ == "__main__":
    unittest.main()

"""Exercise artifact-kind filtering and pagination through the real CLI."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ListKindCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "workspace.sqlite"
        self.config = self.root / "mapping.json"
        self.config.write_text(
            json.dumps(
                {
                    "version": 1,
                    "timestamp": "/time",
                    "severity": "/level",
                    "entity": "/host",
                    "message": "/message",
                    "severity_map": {"info": "info"},
                    "on_error": "fail",
                }
            ),
            encoding="utf-8",
        )
        self.ids = {"raw": [], "normalized": []}
        for number in range(4):
            source = self.root / f"events-{number}.jsonl"
            source.write_text(
                json.dumps(
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "info",
                        "host": f"host-{number}",
                        "message": "ready",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            raw = self.success("ingest", str(source), "--format", "jsonl")[
                "artifact_id"
            ]
            normalized = self.success("normalize", raw, "--config", str(self.config))[
                "artifact_id"
            ]
            self.ids["raw"].append(raw)
            self.ids["normalized"].append(normalized)

    def invoke(self, *args):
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
            timeout=10,
            check=False,
        )

    def success(self, *args):
        result = self.invoke(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_filter_precedes_pagination_and_preserves_order_without_writes(self):
        before = self.success("list")
        all_ids = [item["id"] for item in before["artifacts"]]
        expected_all = sorted(self.ids["raw"] + self.ids["normalized"])
        self.assertEqual(all_ids, expected_all)
        for kind, identifiers in self.ids.items():
            with self.subTest(kind=kind):
                expected = sorted(identifiers)
                filtered = self.success("list", "--kind", kind)["artifacts"]
                self.assertEqual([item["id"] for item in filtered], expected)
                self.assertTrue(all(item["kind"] == kind for item in filtered))
                paged = []
                for offset in range(len(expected)):
                    page = self.success(
                        "list", "--kind", kind, "--limit", "1", "--offset", str(offset)
                    )["artifacts"]
                    self.assertEqual(len(page), 1)
                    paged.extend(item["id"] for item in page)
                self.assertEqual(paged, expected)
                self.assertEqual(len(paged), len(set(paged)))
                self.assertEqual(
                    self.success(
                        "list", "--kind", kind, "--offset", str(len(expected))
                    )["artifacts"],
                    [],
                )
        self.assertEqual(self.success("list", "--kind", "alerted")["artifacts"], [])
        self.assertEqual(self.success("list"), before)

    def test_invalid_kind_fails_without_returning_or_creating_artifacts(self):
        before = self.success("list")
        for kind in ("", "UPPER", "bad/kind", "a" * 33):
            with self.subTest(kind=kind):
                result = self.invoke("list", "--kind", kind)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertTrue(json.loads(result.stderr)["error"])
                self.assertEqual(self.success("list"), before)


if __name__ == "__main__":
    unittest.main()

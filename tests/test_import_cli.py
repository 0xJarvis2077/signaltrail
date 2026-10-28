"""End-to-end contract for the first investigation stage."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ImportCliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root / "investigation.sqlite3"

    def invoke(self, *arguments):
        return subprocess.run(
            [sys.executable, "-S", "-m", "signaltrail", "--db", str(self.database), *arguments],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_import_preserves_events_and_source_identity(self):
        source = self.root / "events.jsonl"
        raw = b'{"host":"node-a","message":"started"}\n{"host":"node-b","count":2}\n'
        source.write_bytes(raw)
        result = self.invoke("ingest", str(source), "--format", "jsonl")
        self.assertEqual(result.returncode, 0, result.stderr)
        imported = json.loads(result.stdout)
        artifact_id = imported["artifact_id"]

        inspected = self.invoke("inspect", artifact_id)
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        header = json.loads(inspected.stdout)
        self.assertEqual(header["kind"], "raw")
        self.assertEqual(header["record_count"], 2)
        self.assertEqual(header["metadata"]["source_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(header["metadata"]["source_size"], len(raw))

        records = self.invoke("events", artifact_id)
        self.assertEqual(records.returncode, 0, records.stderr)
        self.assertEqual(
            json.loads(records.stdout)["events"],
            [
                {"line": 1, "value": {"host": "node-a", "message": "started"}},
                {"line": 2, "value": {"host": "node-b", "count": 2}},
            ],
        )
        verification = self.invoke("verify", artifact_id)
        self.assertEqual(verification.returncode, 0, verification.stderr)
        self.assertTrue(json.loads(verification.stdout)["valid"])

    def test_invalid_input_does_not_publish_partial_artifact(self):
        source = self.root / "bad.jsonl"
        source.write_text('{"host":"first"}\n{broken}\n', encoding="utf-8")
        result = self.invoke("ingest", str(source), "--format", "jsonl")
        self.assertNotEqual(result.returncode, 0)
        listing = self.invoke("list")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        self.assertEqual(json.loads(listing.stdout)["artifacts"], [])


if __name__ == "__main__":
    unittest.main()

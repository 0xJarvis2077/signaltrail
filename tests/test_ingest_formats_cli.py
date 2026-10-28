"""Exercise format selection through the public command interface."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class FormatCliTests(unittest.TestCase):
    def test_log_formats_can_be_imported_and_inspected(self):
        examples = {
            "logfmt": (b'host=node1 level=warn msg="retry scheduled"\n', "host", "node1"),
            "syslog": (b'<34>1 2026-10-28T00:00:00Z node1 app 10 ID - retry\n', "hostname", "node1"),
        }
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for format_name, (content, key, value) in examples.items():
                with self.subTest(format=format_name):
                    source = root / (format_name + ".log")
                    source.write_bytes(content)
                    command = [sys.executable, "-S", "-m", "signaltrail", "--db", str(root / "db")]
                    imported = subprocess.run(
                        command + ["ingest", str(source), "--format", format_name],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(imported.returncode, 0, imported.stderr)
                    result = subprocess.run(
                        command + ["events", json.loads(imported.stdout)["artifact_id"]],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["events"][0]["value"][key], value)


if __name__ == "__main__":
    unittest.main()

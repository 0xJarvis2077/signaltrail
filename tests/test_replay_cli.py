"""CLI replay results signal mismatches to scripts while retaining JSON."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from signaltrail.normalize import normalize, parse_config
from signaltrail.storage import Storage


class ReplayExitStatusTests(unittest.TestCase):
    def test_matching_and_different_replays_have_distinct_exit_statuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "catalog.sqlite"
            config = parse_config(
                {
                    "version": 1,
                    "timestamp": "/time",
                    "severity": "/severity",
                    "entity": "/entity",
                    "message": None,
                    "severity_map": {"error": "error"},
                    "on_error": "quarantine",
                }
            )
            with Storage(database) as store:
                raw = store.store_raw(
                    [
                        (
                            1,
                            {
                                "time": "2026-01-01T00:00:00Z",
                                "severity": "error",
                                "entity": "api",
                            },
                        )
                    ],
                    {"source_sha256": "a" * 64, "source_size": 1},
                )
                correct = normalize(store, raw, config)
                # This artifact has a valid content identity and parent, but its
                # row does not match the transformation described by its recipe.
                inconsistent = store.store(
                    "normalized",
                    raw,
                    {"normalizer_version": 1, "config": config.as_dict()},
                    [(1, {"fabricated": True})],
                )
            for artifact_id, expected_status, expected_match in (
                (correct, 0, True),
                (inconsistent, 1, False),
            ):
                with self.subTest(artifact_id=artifact_id):
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-S",
                            "-m",
                            "signaltrail",
                            "--db",
                            str(database),
                            "replay-normalization",
                            artifact_id,
                        ],
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, expected_status, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["normalized_id"], artifact_id)
                    self.assertIs(report["matched"], expected_match)

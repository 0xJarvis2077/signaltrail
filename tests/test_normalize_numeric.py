"""Explicit numeric severity mappings, including imported syslog events."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from signaltrail.normalize.config import parse_config
from signaltrail.normalize.event import normalize_event

CONFIG = {
    "version": 1,
    "timestamp": "/timestamp",
    "severity": "/severity",
    "entity": "/hostname",
    "message": "/message",
    "severity_map": {"3": "error", "0": "critical", "-9223372036854775808": "info"},
    "on_error": "fail",
}
EVENT = {
    "timestamp": "2026-01-01T00:00:00Z",
    "severity": 3,
    "hostname": "host-a",
    "message": "message",
}


class NumericSeverityTests(unittest.TestCase):
    def setUp(self):
        self.config = parse_config(CONFIG)

    def test_integer_is_mapped_only_through_configured_alias(self):
        event = normalize_event(EVENT, 1, self.config)
        self.assertEqual(event["severity"], "error")
        self.assertEqual(event["issues"], [])
        minimum = normalize_event({**EVENT, "severity": -(2**63)}, 1, self.config)
        self.assertEqual(minimum["severity"], "info")
        unknown = normalize_event({**EVENT, "severity": 7}, 1, self.config)
        self.assertIsNone(unknown["severity"])
        self.assertEqual(
            unknown["issues"], [{"field": "severity", "code": "unknown_severity"}]
        )

    def test_boolean_float_and_unbounded_integer_are_not_coerced(self):
        for value, code in (
            (True, "invalid_type"),
            (3.0, "invalid_type"),
            (2**63, "unknown_severity"),
            (-(2**63) - 1, "unknown_severity"),
            (10**5000, "unknown_severity"),
        ):
            with self.subTest(value=str(type(value)), code=code):
                result = normalize_event({**EVENT, "severity": value}, 1, self.config)
                self.assertIsNone(result["severity"])
                self.assertEqual(
                    result["issues"], [{"field": "severity", "code": code}]
                )

    def test_syslog_import_can_be_normalized_end_to_end(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "input.syslog"
            source.write_text(
                "<11>1 2026-01-01T00:00:00Z host-a app 42 ID - service down\n",
                encoding="utf-8",
            )
            config = root / "config.json"
            config.write_text(json.dumps(CONFIG), encoding="utf-8")
            database = root / "catalog.sqlite"

            def run(*args):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-S",
                        "-m",
                        "signaltrail",
                        "--db",
                        str(database),
                        *args,
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)

            raw = run("ingest", str(source), "--format", "syslog")["artifact_id"]
            normalized = run("normalize", raw, "--config", str(config))["artifact_id"]
            record = run("events", normalized)["events"][0]
            self.assertEqual(record["line"], 1)
            self.assertEqual(record["value"]["severity"], "error")
            self.assertEqual(record["value"]["issues"], [])

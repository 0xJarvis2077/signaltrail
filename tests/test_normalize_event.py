"""Event normalization and per-field diagnostics."""

import copy
import json
import unittest

from signaltrail.normalize.config import parse_config
from signaltrail.normalize.event import normalize_event


def configuration(**overrides):
    document = {
        "version": 1,
        "timestamp": "/when",
        "severity": "/level",
        "entity": "/host",
        "message": "/message",
        "severity_map": {"WARN": "warning", "error": "error", "info": "info"},
        "on_error": "quarantine",
    }
    document.update(overrides)
    return parse_config(document)


class NormalizeEventTests(unittest.TestCase):
    def test_one_record_preserves_meaning_and_leaves_raw_untouched(self) -> None:
        raw = {
            "when": "2026-01-01T09:00:00+09:00",
            "level": " WARN ",
            "host": "001",
            "message": "not started",
        }
        original = copy.deepcopy(raw)
        result = normalize_event(raw, 42, configuration())
        self.assertEqual(
            result,
            {
                "timestamp": "2026-01-01T00:00:00.000000Z",
                "severity": "warning",
                "entity": "001",
                "message": "not started",
                "issues": [],
            },
        )
        self.assertEqual(raw, original)

    def test_missing_null_type_and_invalid_values_have_stable_issue_codes(self) -> None:
        result = normalize_event(
            {"level": None, "host": 27, "message": "ok"}, 1, configuration()
        )
        self.assertEqual(
            result,
            {
                "timestamp": None,
                "severity": None,
                "entity": None,
                "message": "ok",
                "issues": [
                    {"field": "timestamp", "code": "missing"},
                    {"field": "severity", "code": "null"},
                    {"field": "entity", "code": "invalid_type"},
                ],
            },
        )

    def test_invalid_timestamp_and_unknown_level_do_not_echo_source_values(
        self,
    ) -> None:
        raw = {
            "when": "secret-time",
            "level": "secret-level",
            "host": "host",
            "message": None,
        }
        result = normalize_event(raw, 5, configuration())
        self.assertEqual(
            result["issues"],
            [
                {"field": "timestamp", "code": "invalid_timestamp"},
                {"field": "severity", "code": "unknown_severity"},
                {"field": "message", "code": "null"},
            ],
        )
        self.assertNotIn("secret", json.dumps(result))

    def test_message_can_be_unconfigured(self) -> None:
        raw = {"when": "2026-01-01T00:00:00Z", "level": "info", "host": "node"}
        result = normalize_event(raw, 3, configuration(message=None))
        self.assertIsNone(result["message"])
        self.assertEqual(result["issues"], [])

    def test_json_pointer_arrays_and_escaping(self) -> None:
        config = configuration(
            timestamp="/a~1b/0/time",
            severity="/a~1b/0/level",
            entity="/~0host",
            message=None,
        )
        raw = {
            "a/b": [{"time": "2026-01-01T00:00:00Z", "level": "ERROR"}],
            "~host": "node",
        }
        result = normalize_event(raw, 1, config)
        self.assertEqual(result["severity"], "error")
        self.assertEqual(result["entity"], "node")
        self.assertEqual(result["issues"], [])

    def test_limits_are_in_bytes_and_invalid_unicode_is_reported(self) -> None:
        raw = {
            "when": "2026-01-01T00:00:00Z",
            "level": "info",
            "host": "é" * 2049,
            "message": "bad\ud800",
        }
        result = normalize_event(raw, 1, configuration())
        self.assertEqual(
            result["issues"],
            [
                {"field": "entity", "code": "too_long"},
                {"field": "message", "code": "invalid_text"},
            ],
        )
        self.assertIsNone(result["entity"])
        self.assertIsNone(result["message"])

    def test_boundary_length_and_empty_text(self) -> None:
        raw = {
            "when": "2026-01-01T00:00:00Z",
            "level": "info",
            "host": "x" * 4096,
            "message": "",
        }
        result = normalize_event(raw, 1, configuration())
        self.assertEqual(len(result["entity"]), 4096)
        self.assertEqual(result["message"], "")
        self.assertEqual(result["issues"], [])

    def test_invalid_source_arguments_fail_before_normalization(self) -> None:
        for line in (0, -1, True, 2**63):
            with self.subTest(line=line), self.assertRaises(ValueError):
                normalize_event({}, line, configuration())
        with self.assertRaises(TypeError):
            normalize_event([], 1, configuration())


if __name__ == "__main__":
    unittest.main()

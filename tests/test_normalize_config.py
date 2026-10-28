import json
import unittest
from dataclasses import FrozenInstanceError

from signaltrail.normalize.config import ConfigError, parse_config


def config():
    return {
        "version": 1,
        "timestamp": "/time",
        "severity": "/level",
        "entity": "/host",
        "message": "/message",
        "severity_map": {"WARN": "warning", "ERROR": "error"},
        "on_error": "fail",
    }


class ConfigTests(unittest.TestCase):
    def test_canonical_config_is_immutable_and_json_serializable(self):
        input_data = config()
        parsed = parse_config(input_data)
        self.assertEqual(parsed.severity_map, {"warn": "warning", "error": "error"})
        input_data["severity_map"]["NEW"] = "info"
        self.assertNotIn("new", parsed.severity_map)
        with self.assertRaises(TypeError):
            parsed.severity_map["bad"] = "error"
        with self.assertRaises(FrozenInstanceError):
            parsed.on_error = "quarantine"
        canonical = parsed.as_dict()
        canonical["severity_map"]["warn"] = "critical"
        self.assertEqual(parsed.severity_map["warn"], "warning")
        self.assertEqual(parse_config(json.loads(json.dumps(parsed.as_dict()))), parsed)

    def test_optional_message_and_quarantine(self):
        data = config()
        data["message"] = None
        data["on_error"] = "quarantine"
        parsed = parse_config(data)
        self.assertIsNone(parsed.message)
        self.assertEqual(parsed.on_error, "quarantine")

    def test_closed_shape_and_version(self):
        cases = [None, [], {}, {**config(), "extra": 1}]
        no_entity = config()
        del no_entity["entity"]
        cases.append(no_entity)
        for version in (True, 0, 2, "1", None):
            cases.append({**config(), "version": version})
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ConfigError):
                parse_config(value)

    def test_pointer_validation_for_each_field(self):
        for field in ("timestamp", "severity", "entity", "message"):
            for value in ("relative", "/bad~2", "/\ud800", 7, []):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaises(ConfigError),
                ):
                    parse_config({**config(), field: value})
        for field in ("timestamp", "severity", "entity"):
            with self.subTest(field=field), self.assertRaises(ConfigError):
                parse_config({**config(), field: None})

    def test_severity_map_rejects_unknown_targets_collisions_and_bad_keys(self):
        invalid = [
            {},
            [],
            {"a": "warn"},
            {"a": "WARNING"},
            {"a": 1},
            {"Warn": "warning", "warn": "warning"},
            {"ß": "info", "ss": "error"},
            {"": "info"},
            {" warn": "warning"},
            {1: "info"},
            {"\ud800": "info"},
            {"a" * 129: "info"},
            {"İ" * 43: "info"},
            {str(i): "info" for i in range(129)},
        ]
        for aliases in invalid:
            with self.subTest(aliases=aliases), self.assertRaises(ConfigError):
                parse_config({**config(), "severity_map": aliases})

    def test_policy_is_closed(self):
        for value in ("skip", "FAIL", "", None, True):
            with self.subTest(value=value), self.assertRaises(ConfigError):
                parse_config({**config(), "on_error": value})


if __name__ == "__main__":
    unittest.main()

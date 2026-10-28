import json
import unittest
from dataclasses import FrozenInstanceError

from signaltrail.alerts.config import AlertConfigError, parse_alert_config


def data():
    return {
        "version": 1,
        "rules": [
            {"id": "errors", "severity": "error", "min_count": 2, "level": "critical"},
            {
                "id": "warnings",
                "severity": "warning",
                "min_count": 1,
                "level": "warning",
            },
        ],
    }


class AlertConfigTests(unittest.TestCase):
    def test_roundtrip_order_detachment_and_immutable_rules(self):
        original = data()
        config = parse_alert_config(original)
        self.assertEqual(config.as_dict(), original)
        original["rules"][0]["min_count"] = 55
        copy = config.as_dict()
        copy["rules"].clear()
        self.assertEqual(config.rules[0].min_count, 2)
        with self.assertRaises(FrozenInstanceError):
            config.rules[0].min_count = 1
        self.assertEqual(
            parse_alert_config(json.loads(json.dumps(config.as_dict()))), config
        )

    def test_closed_shape_version_and_list_bounds(self):
        for value in (
            None,
            [],
            {},
            {**data(), "extra": 1},
            {"version": True, "rules": []},
            {"version": 2, "rules": []},
            {"version": 1, "rules": []},
            {"version": 1, "rules": "bad"},
            {"version": 1, "rules": [None]},
            {"version": 1, "rules": [{**data()["rules"][0], "extra": 1}]},
        ):
            with self.subTest(value=value), self.assertRaises(AlertConfigError):
                parse_alert_config(value)
        rules = [
            {"id": str(i), "severity": "info", "min_count": 1, "level": "info"}
            for i in range(65)
        ]
        with self.assertRaises(AlertConfigError):
            parse_alert_config({"version": 1, "rules": rules})
        self.assertEqual(
            len(parse_alert_config({"version": 1, "rules": rules[:64]}).rules), 64
        )

    def test_ids_levels_and_thresholds_are_strict(self):
        original = data()["rules"][0]
        invalid = [
            {**original, "id": ""},
            {**original, "id": "with space"},
            {**original, "id": "x" * 65},
            {**original, "id": 1},
            {**original, "severity": "ERROR"},
            {**original, "severity": None},
            {**original, "level": "warn"},
            {**original, "level": 1},
            *[{**original, "min_count": n} for n in (0, -1, 100_001, True, 1.0)],
        ]
        for rule in invalid:
            with self.subTest(rule=rule), self.assertRaises(AlertConfigError):
                parse_alert_config({"version": 1, "rules": [rule]})
        with self.assertRaises(AlertConfigError):
            parse_alert_config({"version": 1, "rules": [original, original]})
        self.assertEqual(
            parse_alert_config(
                {"version": 1, "rules": [{**original, "min_count": 100_000}]}
            )
            .rules[0]
            .min_count,
            100_000,
        )

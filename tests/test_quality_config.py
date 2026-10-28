import json
import unittest
from dataclasses import FrozenInstanceError

from signaltrail.quality.config import QualityConfigError, parse_quality_config


def examples():
    return {
        "version": 1,
        "rules": [
            {"id": "needs-host", "op": "required", "field": "entity"},
            {
                "id": "level",
                "op": "enum",
                "field": "severity",
                "values": ["info", "warning"],
            },
            {
                "id": "short-message",
                "op": "length",
                "field": "message",
                "min": 1,
                "max": 40,
            },
            {"id": "identity", "op": "unique", "fields": ["entity", "timestamp"]},
        ],
    }


class QualityConfigTests(unittest.TestCase):
    def test_roundtrip_order_and_detached_immutable_configuration(self):
        data = examples()
        parsed = parse_quality_config(data)
        self.assertEqual(parsed.as_dict(), data)
        data["rules"][1]["values"].append("error")
        self.assertEqual(parsed.as_dict()["rules"][1]["values"], ["info", "warning"])
        copy = parsed.as_dict()
        copy["rules"][3]["fields"].clear()
        self.assertEqual(
            parsed.as_dict()["rules"][3]["fields"], ["entity", "timestamp"]
        )
        with self.assertRaises(FrozenInstanceError):
            parsed.rules = ()
        self.assertEqual(
            parse_quality_config(json.loads(json.dumps(parsed.as_dict()))), parsed
        )

    def test_closed_top_level_version_and_rule_shape(self):
        invalid = [
            None,
            [],
            {},
            {**examples(), "extra": 1},
            {"version": True, "rules": []},
            {"version": 2, "rules": []},
            {"version": 1, "rules": []},
            {"version": 1, "rules": [None]},
            {"version": 1, "rules": [{"id": "x", "op": "unknown", "field": "entity"}]},
            {
                "version": 1,
                "rules": [{"id": "x", "op": "required", "field": "entity", "extra": 1}],
            },
            {"version": 1, "rules": [{"id": "x", "op": "required"}]},
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(QualityConfigError):
                parse_quality_config(value)

    def test_invalid_ids_fields_or_rule_count_are_rejected(self):
        for identifier in ("", "normalization", "bad id", "a" * 65, "é", True):
            with (
                self.subTest(identifier=identifier),
                self.assertRaises(QualityConfigError),
            ):
                parse_quality_config(
                    {
                        "version": 1,
                        "rules": [
                            {"id": identifier, "op": "required", "field": "entity"}
                        ],
                    }
                )
        duplicate = {
            "version": 1,
            "rules": [{"id": "same", "op": "required", "field": "entity"}] * 2,
        }
        with self.assertRaises(QualityConfigError):
            parse_quality_config(duplicate)
        for value in ("issues", "unknown", None, 1):
            with self.subTest(value=value), self.assertRaises(QualityConfigError):
                parse_quality_config(
                    {
                        "version": 1,
                        "rules": [{"id": "x", "op": "required", "field": value}],
                    }
                )
        with self.assertRaises(QualityConfigError):
            parse_quality_config(
                {
                    "version": 1,
                    "rules": [
                        {"id": str(i), "op": "required", "field": "entity"}
                        for i in range(65)
                    ],
                }
            )

    def test_enum_values_length_and_unicode_limits(self):
        for values in (
            [],
            "x",
            [1],
            ["a", "a"],
            ["\ud800"],
            ["x" * 4097],
            [str(i) for i in range(129)],
            ["x" * 4096 + str(i) for i in range(20)],
            [f"{i:04d}" + "x" * 4092 for i in range(17)],
        ):
            with (
                self.subTest(values=str(values)[:40]),
                self.assertRaises(QualityConfigError),
            ):
                parse_quality_config(
                    {
                        "version": 1,
                        "rules": [
                            {
                                "id": "x",
                                "op": "enum",
                                "field": "severity",
                                "values": values,
                            }
                        ],
                    }
                )
        self.assertEqual(
            parse_quality_config(
                {
                    "version": 1,
                    "rules": [
                        {"id": "x", "op": "enum", "field": "message", "values": [""]}
                    ],
                }
            )
            .rules[0]
            .values,
            ("",),
        )

    def test_length_and_unique_have_strict_types_and_distinct_fields(self):
        for low, high in ((-1, 1), (2, 1), (0, 65537), (True, 1), (0, 1.0)):
            with (
                self.subTest(low=low, high=high),
                self.assertRaises(QualityConfigError),
            ):
                parse_quality_config(
                    {
                        "version": 1,
                        "rules": [
                            {
                                "id": "x",
                                "op": "length",
                                "field": "entity",
                                "min": low,
                                "max": high,
                            }
                        ],
                    }
                )
        for fields in (
            [],
            "entity",
            ["entity", "entity"],
            ["entity", "unknown"],
            [None],
        ):
            with self.subTest(fields=fields), self.assertRaises(QualityConfigError):
                parse_quality_config(
                    {
                        "version": 1,
                        "rules": [{"id": "x", "op": "unique", "fields": fields}],
                    }
                )

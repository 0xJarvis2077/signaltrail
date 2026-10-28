import unittest

from signaltrail.alerts.config import AlertConfig, AlertRule, parse_alert_config
from signaltrail.alerts.engine import AlertEngine, AlertError


def group():
    return {
        "entity": "confidential-node",
        "window_start": "2026-01-01T00:00:00.000000Z",
        "window_end": "2026-01-01T00:01:00.000000Z",
        "count": 3,
        "severity_counts": {"info": 1, "error": 2},
        "source_lines": [1, 3, 9],
    }


def rules():
    return parse_alert_config(
        {
            "version": 1,
            "rules": [
                {"id": "one", "severity": "error", "min_count": 2, "level": "critical"},
                {"id": "two", "severity": "info", "min_count": 1, "level": "info"},
                {
                    "id": "three",
                    "severity": "warning",
                    "min_count": 1,
                    "level": "warning",
                },
                {"id": "four", "severity": "error", "min_count": 3, "level": "error"},
            ],
        }
    )


class AlertEngineTests(unittest.TestCase):
    def test_exact_threshold_multiple_hits_and_order_no_event_values(self):
        engine = AlertEngine(rules())
        result = engine.evaluate(group())
        self.assertEqual(
            result,
            [
                {
                    "rule_id": "one",
                    "level": "critical",
                    "severity": "error",
                    "observed": 2,
                    "threshold": 2,
                },
                {
                    "rule_id": "two",
                    "level": "info",
                    "severity": "info",
                    "observed": 1,
                    "threshold": 1,
                },
            ],
        )
        self.assertNotIn("confidential-node", repr(result))
        self.assertEqual(engine.evaluate(group()), result)

    def test_absent_severity_means_zero_and_produces_no_alert(self):
        config = parse_alert_config(
            {
                "version": 1,
                "rules": [
                    {
                        "id": "missing",
                        "severity": "trace",
                        "min_count": 1,
                        "level": "critical",
                    }
                ],
            }
        )
        self.assertEqual(AlertEngine(config).evaluate(group()), [])

    def test_bad_group_shape_entity_and_timestamps_are_rejected_without_leaking(self):
        invalid = [
            None,
            [],
            {},
            {**group(), "extra": 1},
            {**group(), "entity": ""},
            {**group(), "entity": " "},
            {**group(), "entity": "é" * 2049},
            {**group(), "entity": "\ud800"},
            {**group(), "window_start": None},
            {**group(), "window_start": "2026-01-01T00:00:00Z"},
            {
                **group(),
                "window_start": "2026-01-01T00:00:30.000000Z",
                "window_end": "2026-01-01T00:01:30.000000Z",
            },
            {**group(), "window_end": "2026-01-01T00:00:00.000000Z"},
            {**group(), "window_end": "2026-01-02T00:00:01.000000Z"},
        ]
        engine = AlertEngine(rules())
        for value in invalid:
            with (
                self.subTest(value=repr(value)[:100]),
                self.assertRaises(AlertError) as caught,
            ):
                engine.evaluate(value)
            self.assertNotIn("confidential-node", str(caught.exception))

    def test_invalid_counts_and_source_evidence_fail_closed(self):
        invalid = [
            {**group(), "count": 0},
            {**group(), "count": True},
            {**group(), "count": 100_001},
            {**group(), "severity_counts": {}},
            {**group(), "severity_counts": {"error": 0}},
            {**group(), "severity_counts": {"error": True}},
            {**group(), "severity_counts": {"unknown": 3}},
            {**group(), "severity_counts": {"info": 1}},
            {**group(), "source_lines": [1, 1, 9]},
            {**group(), "source_lines": [1, True, 9]},
            {**group(), "source_lines": [1, 2]},
            {**group(), "source_lines": [0, 3, 9]},
            {**group(), "source_lines": [1, 3, 2**63]},
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(AlertError):
                AlertEngine(rules()).evaluate(value)

    def test_epoch_negative_window_is_valid_and_independent_of_timezone(self):
        value = {
            **group(),
            "window_start": "1969-12-31T23:59:00.000000Z",
            "window_end": "1970-01-01T00:00:00.000000Z",
        }
        self.assertEqual(len(AlertEngine(rules()).evaluate(value)), 2)

    def test_rejects_invalid_config_and_directly_constructed_bad_rules(self):
        with self.assertRaises(AlertError):
            AlertEngine({})
        invalid = AlertConfig((AlertRule("bad", "no-such-level", 1, "error"),))
        with self.assertRaises(ValueError):
            AlertEngine(invalid)

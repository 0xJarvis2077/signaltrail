import json
import unittest

from signaltrail.correlation.config import CorrelationConfig, parse_correlation_config
from signaltrail.correlation.engine import CorrelationEngine, CorrelationError


def record(
    entity="node-a", timestamp="2026-01-01T00:00:00.000000Z", severity="info", **updates
):
    event = {
        "timestamp": timestamp,
        "severity": severity,
        "entity": entity,
        "message": None,
        "issues": [],
    }
    value = {"status": "accepted", "event": event, "violations": []}
    value.update(updates)
    return value


def engine(seconds=60, **limits):
    return CorrelationEngine(
        parse_correlation_config({"version": 1, "window_seconds": seconds}), **limits
    )


class CorrelationEngineTests(unittest.TestCase):
    def test_grouping_windows_severity_and_source_order(self):
        correlation = engine()
        correlation.add(2, record("z", "2026-01-01T00:00:59.999999Z", "warning"))
        correlation.add(5, record("a", "2026-01-01T00:00:01.000000Z", "error"))
        correlation.add(8, record("z", "2026-01-01T00:00:01.000000Z", "info"))
        correlation.add(12, record("z", "2026-01-01T00:01:00.000000Z", "critical"))
        groups = correlation.finish()
        self.assertEqual([line for line, _ in groups], [2, 5, 12])
        self.assertEqual(
            groups[0][1],
            {
                "entity": "z",
                "window_start": "2026-01-01T00:00:00.000000Z",
                "window_end": "2026-01-01T00:01:00.000000Z",
                "count": 2,
                "severity_counts": {"info": 1, "warning": 1},
                "source_lines": [2, 8],
            },
        )
        self.assertEqual(groups[2][1]["window_start"], "2026-01-01T00:01:00.000000Z")
        self.assertEqual(groups[2][1]["source_lines"], [12])

    def test_epoch_negative_fraction_uses_floor_not_truncation(self):
        correlation = engine()
        correlation.add(1, record(timestamp="1969-12-31T23:59:59.500000Z"))
        correlation.add(2, record(timestamp="1970-01-01T00:00:00.000000Z"))
        groups = correlation.finish()
        self.assertEqual(groups[0][1]["window_start"], "1969-12-31T23:59:00.000000Z")
        self.assertEqual(groups[0][1]["window_end"], "1970-01-01T00:00:00.000000Z")
        self.assertEqual(groups[1][1]["window_start"], "1970-01-01T00:00:00.000000Z")

    def test_quarantined_records_are_skipped_but_lines_are_validated(self):
        correlation = engine()
        rejected = record(
            status="quarantined",
            violations=[{"rule_id": "r", "field": "entity", "code": "required"}],
        )
        correlation.add(1, rejected)
        correlation.add(3, record())
        self.assertEqual(correlation.finish()[0][1]["source_lines"], [3])
        other = engine()
        other.add(2, rejected)
        with self.assertRaises(CorrelationError):
            other.add(2, record())

    def test_accepted_events_require_canonical_values_and_valid_assessment(self):
        has_issue = record(entity=None)
        has_issue["event"]["issues"] = [{"field": "entity", "code": "missing"}]
        invalid = [
            None,
            {},
            has_issue,
            record(entity=""),
            record(entity="   "),
            record(entity=None),
            record(timestamp=None),
            record(timestamp="2026-01-01T00:00:00Z"),
            record(timestamp="2026-01-01T00:00:00.000000+00:00"),
            record(timestamp="2026-02-30T00:00:00.000000Z"),
            record(severity=None),
            record(severity="WARN"),
            record(
                status="accepted",
                violations=[{"rule_id": "r", "field": "entity", "code": "required"}],
            ),
            record(status="quarantined", violations=[]),
            record(status="quarantined", violations=[{}]),
            record(
                status="quarantined",
                violations=[{"rule_id": "", "field": "entity", "code": "required"}],
            ),
            record(status="bad"),
            {"status": "accepted", "event": {}, "violations": []},
            record(violations="bad"),
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(CorrelationError):
                engine().add(1, value)
        with self.assertRaises(CorrelationError):
            engine().add(1, record(timestamp="9999-12-31T23:59:59.999999Z"))

    def test_lines_invalid_events_and_config_are_rejected(self):
        correlation = engine()
        for line in (0, -1, True, "1", 2**63):
            with self.subTest(line=line), self.assertRaises(CorrelationError):
                correlation.add(line, record())
        correlation.add(3, record())
        for line in (3, 2):
            with self.subTest(line=line), self.assertRaises(CorrelationError):
                correlation.add(line, record())
        with self.assertRaises(CorrelationError):
            CorrelationEngine({})
        with self.assertRaises(ValueError):
            CorrelationEngine(CorrelationConfig(0))

    def test_limits_do_not_partially_add_a_row(self):
        correlation = engine(max_events=2, max_groups=1, max_entity_bytes=4)
        correlation.add(1, record(entity="aa"))
        with self.assertRaisesRegex(CorrelationError, "group budget"):
            correlation.add(2, record(entity="bb"))
        correlation.add(2, record(entity="aa"))
        with self.assertRaisesRegex(CorrelationError, "event budget"):
            correlation.add(3, record(entity="aa"))
        self.assertEqual(correlation.finish()[0][1]["source_lines"], [1, 2])
        correlation = engine(max_entity_bytes=1)
        with self.assertRaisesRegex(CorrelationError, "entity byte budget"):
            correlation.add(1, record(entity="é"))
        correlation.add(1, record(entity="a"))
        self.assertEqual(correlation.finish()[0][1]["entity"], "a")
        correlation = engine(max_output_bytes=1)
        correlation.add(1, record())
        with self.assertRaisesRegex(CorrelationError, "output byte budget"):
            correlation.finish()

    def test_finish_is_idempotent_detached_and_seals_engine(self):
        correlation = engine()
        self.assertEqual(correlation.finish(), [])
        with self.assertRaises(CorrelationError):
            correlation.add(1, record())
        other = engine()
        other.add(1, record())
        first = other.finish()
        first[0][1]["source_lines"].append(99)
        self.assertEqual(other.finish()[0][1]["source_lines"], [1])

    def test_invalid_limits(self):
        for value in (0, -1, True, 1.2):
            with self.subTest(value=value), self.assertRaises(CorrelationError):
                engine(max_groups=value)

    def test_output_budget_counts_exact_canonical_json_bytes(self):
        original = engine()
        original.add(1, record(entity="é"))
        expected = original.finish()
        size = len(
            json.dumps(
                expected, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        )
        exact = engine(max_output_bytes=size)
        exact.add(1, record(entity="é"))
        self.assertEqual(exact.finish(), expected)
        short = engine(max_output_bytes=size - 1)
        short.add(1, record(entity="é"))
        with self.assertRaisesRegex(CorrelationError, "output byte budget"):
            short.finish()
        with self.assertRaisesRegex(CorrelationError, "output byte budget"):
            engine(max_output_bytes=1).finish()

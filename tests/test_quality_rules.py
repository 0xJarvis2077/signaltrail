import unittest

from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.rules import QualityError, QualityEvaluator


def event(**updates):
    value = {
        "timestamp": "2026-01-01T00:00:00.000000Z",
        "severity": "info",
        "entity": "host-a",
        "message": "ok",
        "issues": [],
    }
    value.update(updates)
    return value


def evaluator(rules, **kwargs):
    return QualityEvaluator(
        parse_quality_config({"version": 1, "rules": rules}), **kwargs
    )


class QualityRulesTests(unittest.TestCase):
    def test_all_rule_issues_and_normalization_evidence_are_preserved(self):
        checks = evaluator(
            [
                {"id": "required", "op": "required", "field": "entity"},
                {"id": "enum", "op": "enum", "field": "severity", "values": ["info"]},
                {
                    "id": "length",
                    "op": "length",
                    "field": "message",
                    "min": 2,
                    "max": 3,
                },
                {"id": "dedupe", "op": "unique", "fields": ["entity", "timestamp"]},
            ]
        )
        issues = checks.check(
            event(
                entity=None,
                severity="warning",
                message="x",
                issues=[{"field": "entity", "code": "missing"}],
            )
        )
        self.assertEqual(
            issues,
            [
                {"rule_id": "normalization", "field": "entity", "code": "missing"},
                {"rule_id": "required", "field": "entity", "code": "required"},
                {"rule_id": "enum", "field": "severity", "code": "not_allowed"},
                {"rule_id": "length", "field": "message", "code": "too_short"},
                {
                    "rule_id": "dedupe",
                    "field": "entity,timestamp",
                    "code": "incomplete_key",
                },
            ],
        )

    def test_enum_length_missing_and_length_is_unicode_codepoints(self):
        checks = evaluator(
            [
                {"id": "enum", "op": "enum", "field": "severity", "values": ["info"]},
                {
                    "id": "length",
                    "op": "length",
                    "field": "message",
                    "min": 1,
                    "max": 2,
                },
            ]
        )
        self.assertEqual(checks.check(event(message="éé")), [])
        self.assertEqual(
            checks.check(event(message="ééé")),
            [{"rule_id": "length", "field": "message", "code": "too_long"}],
        )
        self.assertEqual(
            checks.check(event(severity=None, message=None)),
            [
                {"rule_id": "enum", "field": "severity", "code": "missing_value"},
                {"rule_id": "length", "field": "message", "code": "missing_value"},
            ],
        )

    def test_unique_first_complete_key_wins_even_with_other_issues(self):
        checks = evaluator(
            [
                {"id": "required", "op": "required", "field": "message"},
                {"id": "identity", "op": "unique", "fields": ["entity", "timestamp"]},
            ]
        )
        self.assertEqual(
            checks.check(event(message=None)),
            [{"rule_id": "required", "field": "message", "code": "required"}],
        )
        self.assertEqual(
            checks.check(event()),
            [{"rule_id": "identity", "field": "entity,timestamp", "code": "duplicate"}],
        )
        self.assertEqual(
            checks.check(event(entity="")),
            [
                {
                    "rule_id": "identity",
                    "field": "entity,timestamp",
                    "code": "incomplete_key",
                }
            ],
        )
        self.assertEqual(checks.check(event(entity="host-b")), [])

    def test_unique_budget_failure_does_not_mutate_any_key_for_that_row(self):
        checks = evaluator(
            [
                {"id": "entity", "op": "unique", "fields": ["entity"]},
                {"id": "time", "op": "unique", "fields": ["timestamp"]},
            ],
            max_unique_keys=1,
        )
        with self.assertRaisesRegex(QualityError, "budget"):
            checks.check(event(entity="a"))
        self.assertEqual(
            checks.check(event(entity="a", timestamp=None)),
            [{"rule_id": "time", "field": "timestamp", "code": "incomplete_key"}],
        )
        self.assertEqual(
            checks.check(event(entity="a", timestamp=None)),
            [
                {"rule_id": "entity", "field": "entity", "code": "duplicate"},
                {"rule_id": "time", "field": "timestamp", "code": "incomplete_key"},
            ],
        )

    def test_unique_byte_budget_counts_utf8_and_keeps_values_out_of_errors(self):
        checks = evaluator(
            [{"id": "u", "op": "unique", "fields": ["entity"]}], max_unique_bytes=1
        )
        with self.assertRaises(QualityError) as caught:
            checks.check(event(entity="é"))
        self.assertNotIn("é", str(caught.exception))
        self.assertEqual(checks.check(event(entity="x")), [])

    def test_invalid_shapes_and_malicious_issue_codes_fail_without_values(self):
        checks = evaluator([{"id": "u", "op": "required", "field": "entity"}])
        for value in (
            None,
            {},
            event(entity=4),
            event(entity="\ud800"),
            event(entity="é" * 2049),
            event(issues="bad"),
            event(issues=[{"field": "entity", "code": "secret-value"}]),
            event(issues=[{"field": "entity", "code": "null"}] * 2),
            event(issues=[{"field": "entity", "code": "null"}]),
            event(
                entity=None, issues=[{"field": "entity", "code": "invalid_timestamp"}]
            ),
        ):
            with (
                self.subTest(value=repr(value)[:100]),
                self.assertRaises(QualityError) as caught,
            ):
                checks.check(value)
            self.assertNotIn("secret-value", str(caught.exception))

    def test_invalid_budgets_and_config_are_rejected(self):
        with self.assertRaises(QualityError):
            QualityEvaluator({})
        for value in (0, -1, True):
            with self.subTest(value=value), self.assertRaises(QualityError):
                evaluator(
                    [{"id": "x", "op": "required", "field": "entity"}],
                    max_unique_keys=value,
                )

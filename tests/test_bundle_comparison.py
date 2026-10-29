import copy
import json
import unittest

from signaltrail.bundle_compare.comparison import ComparisonError, compare_summaries


def summary(seed: int = 1) -> dict:
    ids = [f"{seed + i:064x}" for i in range(5)]
    configs = [None] + [f"{20 + i:064x}" for i in range(4)]
    kinds = ("raw", "normalized", "validated", "correlated", "alerted")
    return {
        "bundle_sha256": f"{seed + 100:064x}",
        "root_artifact": ids[-1],
        "rule_sha256": {
            "validated": {"entity": "a" * 64},
            "alerted": {"errors": "b" * 64},
        },
        "lineage": {
            kind: {"id": identifier, "config_sha256": digest}
            for kind, identifier, digest in zip(kinds, ids, configs)
        },
        "metrics": {
            "raw": {"records": 3},
            "normalized": {
                "records": 3,
                "with_issues": 1,
                "issue_counts": {"severity": {"null": 1}},
            },
            "validated": {
                "records": 3,
                "accepted": 2,
                "quarantined": 1,
                "violation_counts": {"normalization": {"null": 1}},
            },
            "correlated": {"groups": 2, "events": 2, "severity_counts": {"error": 2}},
            "alerted": {
                "groups": 2,
                "alert_count": 2,
                "groups_with_alerts": 2,
                "by_rule": {"errors": 2},
                "by_level": {"critical": 2},
            },
        },
    }


def empty(seed: int = 1) -> dict:
    value = summary(seed)
    value["metrics"] = {
        "raw": {"records": 0},
        "normalized": {"records": 0, "with_issues": 0, "issue_counts": {}},
        "validated": {
            "records": 0,
            "accepted": 0,
            "quarantined": 0,
            "violation_counts": {},
        },
        "correlated": {"groups": 0, "events": 0, "severity_counts": {}},
        "alerted": {
            "groups": 0,
            "alert_count": 0,
            "groups_with_alerts": 0,
            "by_rule": {},
            "by_level": {},
        },
    }
    return value


class ComparisonTests(unittest.TestCase):
    def test_same_bundle_zero_deltas_and_detached_result(self):
        left = summary()
        result = compare_summaries(left, left)
        self.assertTrue(result["same_raw"])
        self.assertTrue(all(result["recipe_compatibility"].values()))
        self.assertEqual(result["deltas"]["alerted"]["by_rule"], {"errors": 0})
        self.assertEqual(result["config_changes"]["raw"], "not_applicable")
        self.assertEqual(result["rule_changes"]["alerted"], {"errors": "equal"})
        result["left"]["metrics"]["raw"]["records"] = 900
        self.assertEqual(left["metrics"]["raw"]["records"], 3)
        self.assertIn("caller_ordered", result["interpretation"])

    def test_reverse_changes_sign_for_each_numeric_leaf(self):
        left, right = summary(), empty(101)
        forward = compare_summaries(left, right)
        backward = compare_summaries(right, left)
        self.assertFalse(forward["same_raw"])
        self.assertEqual(
            forward["deltas"]["normalized"]["issue_counts"], {"severity": {"null": -1}}
        )
        self.assertEqual(forward["deltas"]["alerted"]["by_rule"], {"errors": -2})

        def check(first, second):
            if isinstance(first, dict):
                self.assertEqual(first.keys(), second.keys())
                for key in first:
                    check(first[key], second[key])
            else:
                self.assertEqual(first, -second)

        check(forward["deltas"], backward["deltas"])

    def test_recipe_change_cascades_to_downstream(self):
        left, right = summary(), summary(101)
        right["lineage"]["validated"]["config_sha256"] = "f" * 64
        result = compare_summaries(left, right)
        self.assertEqual(result["config_changes"]["validated"], "changed")
        self.assertEqual(result["config_changes"]["correlated"], "equal")
        self.assertEqual(
            result["recipe_compatibility"],
            {
                "raw": True,
                "normalized": True,
                "validated": False,
                "correlated": False,
                "alerted": False,
            },
        )

    def test_rule_definition_changes_are_reported_independently(self):
        left, right = summary(), summary(101)
        right["lineage"]["validated"]["config_sha256"] = "f" * 64
        right["rule_sha256"]["validated"]["entity"] = "d" * 64
        result = compare_summaries(left, right)
        self.assertEqual(
            result["rule_changes"]["validated"], {"entity": "changed_definition"}
        )
        self.assertEqual(result["rule_changes"]["alerted"], {"errors": "equal"})
        self.assertFalse(result["recipe_compatibility"]["alerted"])

        right["rule_sha256"]["validated"]["entity"] = "bad"
        with self.assertRaises(ComparisonError):
            compare_summaries(left, right)

    def test_distinct_categories_and_empty_input(self):
        left, right = summary(), empty(101)
        right["metrics"] = copy.deepcopy(left["metrics"])
        right["metrics"]["normalized"]["issue_counts"] = {"entity": {"missing": 1}}
        right["metrics"]["validated"]["violation_counts"] = {
            "normalization": {"missing": 1}
        }
        right["metrics"]["alerted"]["by_rule"] = {"new-rule": 2}
        right["rule_sha256"]["alerted"] = {"new-rule": "c" * 64}
        result = compare_summaries(left, right)
        self.assertEqual(
            result["deltas"]["normalized"]["issue_counts"],
            {"entity": {"missing": 1}, "severity": {"null": -1}},
        )
        self.assertEqual(
            result["deltas"]["alerted"]["by_rule"], {"errors": -2, "new-rule": 2}
        )
        self.assertEqual(
            result["rule_changes"]["alerted"],
            {"errors": "removed", "new-rule": "added"},
        )
        self.assertEqual(
            compare_summaries(empty(), empty())["deltas"]["raw"]["records"], 0
        )

    def test_reject_invalid_structure_identity_and_numeric_types(self):
        variants = []
        for field in ("records",):
            for invalid in (True, -1, 100_001, 1.0, 2**128, None):
                value = summary()
                value["metrics"]["raw"][field] = invalid
                variants.append(value)
        for invalid in ("A" * 64, "a" * 63, 1, None):
            value = summary()
            value["bundle_sha256"] = invalid
            variants.append(value)
        value = summary()
        value["private"] = "should never appear"
        variants.append(value)
        value = summary()
        value["lineage"]["raw"]["config_sha256"] = "a" * 64
        variants.append(value)
        for invalid in variants:
            with self.subTest(invalid=invalid), self.assertRaises(ComparisonError):
                compare_summaries(invalid, summary(101))

    def test_reject_inconsistent_counts_and_same_artifact_conflict(self):
        for section, field, value in (
            ("normalized", "with_issues", 0),
            ("validated", "accepted", 3),
            ("correlated", "events", 1),
            ("alerted", "alert_count", 1),
            ("alerted", "groups", 1),
        ):
            invalid = summary(101)
            invalid["metrics"][section][field] = value
            with (
                self.subTest(section=section, field=field),
                self.assertRaises(ComparisonError),
            ):
                compare_summaries(summary(), invalid)
        invalid = summary()
        invalid["metrics"]["alerted"]["by_rule"] = {"different": 2}
        with self.assertRaises(ComparisonError):
            compare_summaries(summary(), invalid)

    def test_reject_unbounded_or_invalid_categories(self):
        for category in (
            {"sensitive raw value/": 1},
            {"x": True},
            {"a" * 65: 1},
            {str(i): 1 for i in range(513)},
        ):
            invalid = summary(101)
            invalid["metrics"]["alerted"]["by_rule"] = category
            with self.subTest(category=category), self.assertRaises(ComparisonError):
                compare_summaries(summary(), invalid)
        invalid = summary(101)
        invalid["metrics"]["normalized"]["issue_counts"] = {"raw secret": {"null": 1}}
        with self.assertRaises(ComparisonError):
            compare_summaries(summary(), invalid)

    def test_real_bundles_mark_changed_rule_definition(self):
        from tests.test_bundle_compare_cli import BundleCompareCliTests

        case = BundleCompareCliTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.rules.write_text(
            json.dumps(
                {
                    "version": 1,
                    "rules": [
                        {
                            "id": "one-error",
                            "severity": "error",
                            "min_count": 2,
                            "level": "critical",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        changed = case.bundle("changed", 1)
        result = case.run_ok("compare-bundles", str(case.left), str(changed))
        self.assertTrue(result["same_raw"])
        self.assertEqual(result["deltas"]["alerted"]["by_rule"], {"one-error": -1})
        self.assertEqual(
            result["rule_changes"]["alerted"], {"one-error": "changed_definition"}
        )
        self.assertEqual(result["rule_changes"]["validated"], {"entity": "equal"})
        self.assertEqual(result["config_changes"]["alerted"], "changed")
        self.assertFalse(result["recipe_compatibility"]["alerted"])
        rendered = json.dumps(result)
        for private in ("private-host", "min_count", "threshold"):
            self.assertNotIn(private, rendered)


if __name__ == "__main__":
    unittest.main()

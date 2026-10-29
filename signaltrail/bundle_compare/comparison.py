"""Compare bounded summaries of independently verified delivery bundles.

The result exposes rule IDs and issue categories, which may themselves be
sensitive. Recipe compatibility is not evidence that the populations or time
periods are comparable. Left and right are caller-selected, not timestamps.
This pure function validates summary structure but cannot verify bundle origin;
callers must obtain summaries from semantically verified private snapshots.
"""

import re
from copy import deepcopy
from typing import Any

from signaltrail.bundle_compare.compatibility import KINDS, compare_recipes
from signaltrail.normalize.config import LEVELS

_MAX_RECORDS = 100_000
_MAX_GROUPS = 10_000
_MAX_CATEGORY_KEYS = 512
_MAX_CATEGORY_ENTRIES = 4096
_ID = re.compile(r"[0-9a-f]{64}\Z")
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_CODE = re.compile(r"[a-z][a-z_]{0,63}\Z")
_FIELDS = frozenset({"timestamp", "severity", "entity", "message"})
_METRIC_KEYS = {
    "raw": {"records"},
    "normalized": {"records", "with_issues", "issue_counts"},
    "validated": {"records", "accepted", "quarantined", "violation_counts"},
    "correlated": {"groups", "events", "severity_counts"},
    "alerted": {"groups", "alert_count", "groups_with_alerts", "by_rule", "by_level"},
}


class ComparisonError(ValueError):
    """A summary is invalid, inconsistent, or exceeds comparison budgets."""


def _object(value: Any, keys: set[str]) -> dict[str, Any]:
    if type(value) is not dict or len(value) != len(keys) or set(value) != keys:
        raise ComparisonError("invalid summary structure")
    return value


def _identifier(value: Any) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


def _integer(value: Any, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ComparisonError("invalid or excessive summary count")
    return value


def _category(
    value: Any,
    key_pattern: re.Pattern[str] | None = None,
    allowed: frozenset[str] | None = None,
) -> dict[str, int]:
    if type(value) is not dict or len(value) > _MAX_CATEGORY_KEYS:
        raise ComparisonError("invalid or excessive summary categories")
    for key, count in value.items():
        if (
            type(key) is not str
            or (key_pattern is not None and not key_pattern.fullmatch(key))
            or (allowed is not None and key not in allowed)
        ):
            raise ComparisonError("invalid summary category")
        _integer(count, _MAX_RECORDS * 68)
    return value


def _nested_categories(
    value: Any,
    pattern: re.Pattern[str] | None = None,
    allowed: frozenset[str] | None = None,
) -> dict[str, dict[str, int]]:
    if type(value) is not dict or len(value) > _MAX_CATEGORY_KEYS:
        raise ComparisonError("invalid or excessive summary categories")
    total_entries = 0
    for key, counts in value.items():
        if (
            type(key) is not str
            or (pattern is not None and not pattern.fullmatch(key))
            or (allowed is not None and key not in allowed)
        ):
            raise ComparisonError("invalid summary category")
        counts = _category(counts, _CODE)
        total_entries += len(counts)
        if total_entries > _MAX_CATEGORY_ENTRIES:
            raise ComparisonError("summary category budget exceeded")
    return value


def _validate(summary: Any) -> dict[str, Any]:
    data = _object(
        summary, {"bundle_sha256", "root_artifact", "lineage", "metrics", "rule_sha256"}
    )
    if not _identifier(data["bundle_sha256"]) or not _identifier(data["root_artifact"]):
        raise ComparisonError("invalid summary identity")
    lineage = _object(data["lineage"], set(KINDS))
    ids: set[str] = set()
    for kind in KINDS:
        item = _object(lineage[kind], {"id", "config_sha256"})
        identifier, digest = item["id"], item["config_sha256"]
        if not _identifier(identifier) or identifier in ids:
            raise ComparisonError("invalid summary lineage")
        if (kind == "raw" and digest is not None) or (
            kind != "raw" and not _identifier(digest)
        ):
            raise ComparisonError("invalid summary recipe fingerprint")
        ids.add(identifier)
    if lineage["alerted"]["id"] != data["root_artifact"]:
        raise ComparisonError("summary root disagrees with lineage")
    rule_hashes = _object(data["rule_sha256"], {"validated", "alerted"})
    for kind in ("validated", "alerted"):
        rules = rule_hashes[kind]
        if type(rules) is not dict or not 1 <= len(rules) <= 64:
            raise ComparisonError("invalid rule fingerprint list")
        for rule_id, digest in rules.items():
            if (
                type(rule_id) is not str
                or not _RULE.fullmatch(rule_id)
                or (kind == "validated" and rule_id == "normalization")
                or not _identifier(digest)
            ):
                raise ComparisonError("invalid rule fingerprint")
    metrics = _object(data["metrics"], set(KINDS))
    for kind in KINDS:
        _object(metrics[kind], _METRIC_KEYS[kind])
    raw, norm, quality, corr, alerts = (metrics[kind] for kind in KINDS)
    records = _integer(raw["records"], _MAX_RECORDS)
    for stage in (norm, quality):
        if _integer(stage["records"], _MAX_RECORDS) != records:
            raise ComparisonError("event counts disagree across stages")
    issues = _integer(norm["with_issues"], records)
    issue_counts = _nested_categories(norm["issue_counts"], allowed=_FIELDS)
    issue_total = sum(sum(c.values()) for c in issue_counts.values())
    if not issues <= issue_total <= issues * 4 or any(
        sum(c.values()) > records for c in issue_counts.values()
    ):
        raise ComparisonError("normalization issue counts disagree")
    accepted = _integer(quality["accepted"], records)
    quarantined = _integer(quality["quarantined"], records)
    if accepted + quarantined != records:
        raise ComparisonError("quality status counts disagree")
    violations = _nested_categories(quality["violation_counts"], pattern=_RULE)
    if not violations.keys() <= (rule_hashes["validated"].keys() | {"normalization"}):
        raise ComparisonError("violations refer to an unknown quality rule")
    violation_total = sum(sum(c.values()) for c in violations.values())
    if not quarantined <= violation_total <= quarantined * 68 or issues > quarantined:
        raise ComparisonError("quality violation counts disagree")
    groups = _integer(corr["groups"], _MAX_GROUPS)
    events = _integer(corr["events"], _MAX_RECORDS)
    severities = _category(corr["severity_counts"], allowed=frozenset(LEVELS))
    if (
        events != accepted
        or sum(severities.values()) != events
        or groups > events
        or (events > 0 and groups == 0)
    ):
        raise ComparisonError("correlation counts disagree")
    if _integer(alerts["groups"], _MAX_GROUPS) != groups:
        raise ComparisonError("alert group count disagrees")
    alert_count = _integer(alerts["alert_count"], _MAX_GROUPS * 64)
    with_alerts = _integer(alerts["groups_with_alerts"], groups)
    by_rule = _category(alerts["by_rule"], _RULE)
    if not by_rule.keys() <= rule_hashes["alerted"].keys():
        raise ComparisonError("alerts refer to an unknown alert rule")
    by_level = _category(alerts["by_level"], allowed=frozenset(LEVELS))
    if (
        sum(by_rule.values()) != alert_count
        or sum(by_level.values()) != alert_count
        or with_alerts > alert_count
        or alert_count > with_alerts * 64
        or any(count > groups for count in by_rule.values())
    ):
        raise ComparisonError("alert counts disagree")
    return data


def _delta(left: Any, right: Any) -> Any:
    if type(left) is int and type(right) is int:
        return right - left
    if type(left) is dict and type(right) is dict:
        result: dict[str, Any] = {}
        for key in sorted(left.keys() | right.keys()):
            if key in left and key in right:
                result[key] = _delta(left[key], right[key])
            elif key in left:
                result[key] = _negate(left[key])
            else:
                result[key] = deepcopy(right[key])
        return result
    raise ComparisonError("summary metric shapes disagree")


def _negate(value: Any) -> Any:
    if type(value) is int:
        return -value
    if type(value) is dict:
        return {key: _negate(value[key]) for key in sorted(value)}
    raise ComparisonError("summary metric shapes disagree")


def compare_summaries(left: dict, right: dict) -> dict[str, Any]:
    """Return right-minus-left metrics, recipe compatibility and source identity.

    Both summaries are checked for bounded structure and consistency, and the
    returned values are independent copies. Classification labels (especially
    rule IDs) may contain sensitive identifiers. A matching recipe fingerprint
    does not establish common coverage, order, population or causation.
    """
    first, second = _validate(left), _validate(right)
    for index, kind in enumerate(KINDS):
        if first["lineage"][kind]["id"] == second["lineage"][kind]["id"]:
            for parent in KINDS[: index + 1]:
                if (
                    first["lineage"][parent] != second["lineage"][parent]
                    or first["metrics"][parent] != second["metrics"][parent]
                ):
                    raise ComparisonError("identical artifact has inconsistent summary")
                if parent in ("validated", "alerted") and (
                    first["rule_sha256"][parent] != second["rule_sha256"][parent]
                ):
                    raise ComparisonError("identical artifact has inconsistent rules")
    rule_changes = {}
    for kind in ("validated", "alerted"):
        left_rules, right_rules = (
            first["rule_sha256"][kind],
            second["rule_sha256"][kind],
        )
        changes = {}
        for rule_id in sorted(left_rules.keys() | right_rules.keys()):
            if rule_id not in left_rules:
                changes[rule_id] = "added"
            elif rule_id not in right_rules:
                changes[rule_id] = "removed"
            elif left_rules[rule_id] == right_rules[rule_id]:
                changes[rule_id] = "equal"
            else:
                changes[rule_id] = "changed_definition"
        rule_changes[kind] = changes
    return {
        "left": deepcopy(first),
        "right": deepcopy(second),
        "same_raw": first["lineage"]["raw"]["id"] == second["lineage"]["raw"]["id"],
        **compare_recipes(first["lineage"], second["lineage"]),
        "rule_changes": rule_changes,
        "deltas": _delta(first["metrics"], second["metrics"]),
        "interpretation": "caller_ordered; matching_recipes_do_not_establish_population_or_time_period",
    }

"""Compare alert decisions without exposing group or event content."""

from contextlib import closing
from copy import deepcopy
from typing import Any

from signaltrail.alerts.config import AlertConfig
from signaltrail.alerts.engine import AlertEngine
from signaltrail.alerts.report import _config, _limit, _records, _Summary
from signaltrail.alerts.service import AlertServiceError
from signaltrail.correlation.report import correlation_report
from signaltrail.storage import Artifact, Storage
from signaltrail.storage.encoding import json_bytes

MAX_GROUPS = 10_000
MAX_INPUT_ROWS = 100_000
MAX_SAMPLE_BYTES = 2 * 1024 * 1024


def _bounded_header(store: Storage, artifact_id: str, kind: str, rows: int) -> Artifact:
    """Apply work limits to lineage headers before the potentially costly replay."""
    header = store.get(artifact_id, kind)
    if (
        type(header.record_count) is not int
        or header.record_count < 0
        or header.record_count > min(rows, store.limits.records)
        or type(header.byte_count) is not int
        or header.byte_count < 0
        or header.byte_count > store.limits.total_bytes
    ):
        raise AlertServiceError("alert comparison input budget exceeded")
    return header


def _check_lineage_budgets(store: Storage, correlated_id: str) -> None:
    correlated = _bounded_header(store, correlated_id, "correlated", MAX_GROUPS)
    if correlated.parent_id is None:
        raise AlertServiceError("correlated artifact is missing validated parent")
    validated = _bounded_header(
        store, correlated.parent_id, "validated", MAX_INPUT_ROWS
    )
    if validated.parent_id is None:
        raise AlertServiceError("validated artifact is missing normalized parent")
    normalized = _bounded_header(
        store, validated.parent_id, "normalized", MAX_INPUT_ROWS
    )
    if normalized.parent_id is None:
        raise AlertServiceError("normalized artifact is missing raw parent")
    _bounded_header(store, normalized.parent_id, "raw", MAX_INPUT_ROWS)


def _side(summary: _Summary) -> dict[str, Any]:
    result = summary.result()
    return {
        "config_sha256": result["config_sha256"],
        "alert_count": result["alert_count"],
        "groups_with_alerts": result["groups_with_alerts"],
        "by_rule": result["by_rule"],
        "by_level": result["by_level"],
    }


def compare_alerts(
    store: Storage,
    correlated_id: str,
    left: AlertConfig,
    right: AlertConfig,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Compare rules across a semantically replayed correlation snapshot.

    Within each group, a rule ID present only on the right is added and one
    only on the left is removed. Matching IDs are changed if any alert field
    (including threshold, level, severity or observed count) differs; identical
    alerts count as unchanged. IDs of rules that did not fire are not counted.
    Only hashes, aggregate counts, source lines and changed rule IDs are
    returned. Exceeding the group, lineage or sample byte budget fails closed.
    """
    _limit(sample_limit)
    left, right = _config(left), _config(right)
    left_engine, right_engine = AlertEngine(left), AlertEngine(right)
    left_summary, right_summary = (
        _Summary(correlated_id, left, 0),
        _Summary(correlated_id, right, 0),
    )
    added_total = removed_total = changed_total = unchanged_total = 0
    changed_groups = unchanged_groups = 0
    samples: list[dict[str, Any]] = []
    sample_bytes = 2  # Empty canonical JSON array, including its brackets.
    with store.read_snapshot():
        _check_lineage_budgets(store, correlated_id)
        correlation = correlation_report(store, correlated_id, sample_limit=0)
        with closing(_records(store, correlated_id, "correlated")) as source:
            for line, group in source:
                left_alerts = left_engine.evaluate(deepcopy(group))
                right_alerts = right_engine.evaluate(deepcopy(group))
                left_summary.add(line, left_alerts)
                right_summary.add(line, right_alerts)
                first = {alert["rule_id"]: alert for alert in left_alerts}
                second = {alert["rule_id"]: alert for alert in right_alerts}
                added = sorted(second.keys() - first.keys())
                removed = sorted(first.keys() - second.keys())
                shared = first.keys() & second.keys()
                changed = sorted(
                    rule_id for rule_id in shared if first[rule_id] != second[rule_id]
                )
                unchanged = len(shared) - len(changed)
                added_total += len(added)
                removed_total += len(removed)
                changed_total += len(changed)
                unchanged_total += unchanged
                if added or removed or changed:
                    changed_groups += 1
                    if len(samples) < sample_limit:
                        sample = {
                            "line": line,
                            "added": added,
                            "removed": removed,
                            "changed": changed,
                        }
                        sample_bytes += len(json_bytes(sample)) + bool(samples)
                        if sample_bytes > MAX_SAMPLE_BYTES:
                            raise AlertServiceError(
                                "alert comparison sample byte budget exceeded"
                            )
                        samples.append(sample)
                else:
                    unchanged_groups += 1
        if left_summary.group_count != correlation["group_count"]:
            raise AlertServiceError("alert comparison group totals disagree")
    return {
        "correlated_id": correlated_id,
        "group_count": left_summary.group_count,
        "left": _side(left_summary),
        "right": _side(right_summary),
        "added_alerts": added_total,
        "removed_alerts": removed_total,
        "changed_alerts": changed_total,
        "unchanged_alerts": unchanged_total,
        "changed_groups": changed_groups,
        "unchanged_groups": unchanged_groups,
        "samples": samples,
        "omitted_samples": changed_groups - len(samples),
    }

"""Compare two normalization recipes without publishing an artifact."""

from typing import Any

from signaltrail.normalize.config import NormalizeConfig, parse_config
from signaltrail.normalize.event import normalize_event
from signaltrail.normalize.service import NormalizeError
from signaltrail.storage import Storage

FIELDS = ("timestamp", "severity", "entity", "message")
MAX_SAMPLES = 1000


def compare(
    store: Storage,
    raw_id: str,
    left: NormalizeConfig,
    right: NormalizeConfig,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Compare both recipes across one verified snapshot of a raw artifact.

    The full source is processed even when a recipe specifies ``on_error=fail``;
    no derived artifact is written. A field changes when its canonical value or
    its issue code changes. An issue improves when it disappears and worsens
    when one appears. A change between two issue codes is counted separately,
    not assigned a quality ranking. Samples contain source lines and field
    names only; configuration values are included because they define the
    recipes, but input event values are never copied to the result.

    The two recipe copies, parent verification, and iteration are kept in a
    single read snapshot. Reports contain complete counts even when samples are
    truncated. ``sample_limit`` accepts 0 through 1000 inclusive.
    The header is checked against the store's record and total-byte budgets
    before verification; integrity verification still scans the stored records
    even if a damaged header understates their actual size.
    """
    if type(sample_limit) is not int or not 0 <= sample_limit <= MAX_SAMPLES:
        raise NormalizeError(f"sample_limit must be between 0 and {MAX_SAMPLES}")
    if not isinstance(left, NormalizeConfig) or not isinstance(right, NormalizeConfig):
        raise NormalizeError("both recipes must be a NormalizeConfig")
    left = parse_config(left.as_dict())
    right = parse_config(right.as_dict())
    fields = {
        name: {
            "changed": 0,
            "left_issues": 0,
            "right_issues": 0,
            "improved": 0,
            "worsened": 0,
            "issue_code_changed": 0,
        }
        for name in FIELDS
    }
    report: dict[str, Any] = {
        "raw_id": raw_id,
        "left_config": left.as_dict(),
        "right_config": right.as_dict(),
        "event_count": 0,
        "changed_events": 0,
        "left_events_with_issues": 0,
        "right_events_with_issues": 0,
        "improved_events": 0,
        "worsened_events": 0,
        "fields": fields,
        "samples": [],
        "omitted_samples": 0,
    }
    with store.read_snapshot():
        header = store.get(raw_id, "raw")
        if (
            type(header.record_count) is not int
            or header.record_count < 0
            or header.record_count > store.limits.records
            or type(header.byte_count) is not int
            or header.byte_count < 0
            or header.byte_count > store.limits.total_bytes
        ):
            raise NormalizeError("raw artifact exceeds comparison resource limits")
        store.verify(raw_id, "raw")
        records = store.iterate(raw_id, "raw")
        total = 0
        try:
            for line, raw in records:
                total += 1
                if total > store.limits.records:
                    raise NormalizeError("raw artifact exceeds comparison record limit")
                before = normalize_event(raw, line, left)
                after = normalize_event(raw, line, right)
                before_issues = {
                    item["field"]: item["code"] for item in before["issues"]
                }
                after_issues = {item["field"]: item["code"] for item in after["issues"]}
                changed, improved, worsened = [], [], []
                report["event_count"] += 1
                report["left_events_with_issues"] += bool(before_issues)
                report["right_events_with_issues"] += bool(after_issues)
                for name in FIELDS:
                    first = before_issues.get(name)
                    second = after_issues.get(name)
                    stats = fields[name]
                    stats["left_issues"] += first is not None
                    stats["right_issues"] += second is not None
                    if first is not None and second is None:
                        stats["improved"] += 1
                        improved.append(name)
                    elif first is None and second is not None:
                        stats["worsened"] += 1
                        worsened.append(name)
                    elif first is not None and second is not None and first != second:
                        stats["issue_code_changed"] += 1
                    if before[name] != after[name] or first != second:
                        stats["changed"] += 1
                        changed.append(name)
                report["improved_events"] += bool(improved)
                report["worsened_events"] += bool(worsened)
                if changed:
                    report["changed_events"] += 1
                    if len(report["samples"]) < sample_limit:
                        report["samples"].append(
                            {
                                "line": line,
                                "fields": changed,
                                "improved": improved,
                                "worsened": worsened,
                            }
                        )
                    else:
                        report["omitted_samples"] += 1
        finally:
            close = getattr(records, "close", None)
            if callable(close):
                close()
    return report

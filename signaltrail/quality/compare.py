"""Compare quality decisions without writing artifacts or exposing values."""

from contextlib import closing
from copy import deepcopy
from typing import Any

from signaltrail.normalize.service import replay_normalization
from signaltrail.quality.config import QualityConfig
from signaltrail.quality.report import _config, _records, _sample_limit, _Summary
from signaltrail.quality.rules import QualityEvaluator
from signaltrail.quality.service import QualityServiceError
from signaltrail.storage import Storage


def _side(summary: _Summary) -> dict[str, Any]:
    """Return value-free counts, retaining only the recipe fingerprint."""
    result = summary.result()
    return {
        "config_sha256": result["config_sha256"],
        "accepted": result["accepted"],
        "quarantined": result["quarantined"],
        "violations": result["violations"],
    }


def compare_quality(
    store: Storage,
    normalized_id: str,
    left: QualityConfig,
    right: QualityConfig,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Compare complete quality decisions on the same verified event snapshot.

    Improvement means quarantine on the left and acceptance on the right;
    worsening means the reverse. An unchanged status is counted as unchanged
    even when its violation codes differ; per-side counts preserve those
    differences. Only changed line numbers, status categories, issue codes,
    and recipe hashes are returned. No artifact is published.
    """
    _sample_limit(sample_limit)
    left = _config(left)
    right = _config(right)
    left_engine = QualityEvaluator(left)
    right_engine = QualityEvaluator(right)
    left_summary = _Summary(normalized_id, left, 0)
    right_summary = _Summary(normalized_id, right, 0)
    improved = worsened = unchanged = 0
    samples: list[dict[str, Any]] = []
    with store.read_snapshot():
        header = store.get(normalized_id, "normalized")
        if (
            type(header.record_count) is not int
            or header.record_count < 0
            or header.record_count > store.limits.records
            or type(header.byte_count) is not int
            or header.byte_count < 0
            or header.byte_count > store.limits.total_bytes
        ):
            raise QualityServiceError("normalized artifact exceeds comparison limits")
        store.verify(normalized_id, "normalized")
        if not replay_normalization(store, normalized_id)["matched"]:
            raise QualityServiceError("normalized artifact failed semantic replay")
        with closing(_records(store, normalized_id, "normalized")) as source:
            for line, event in source:
                first = left_engine.check(deepcopy(event))
                second = right_engine.check(deepcopy(event))
                left_summary.add(line, first)
                right_summary.add(line, second)
                if first and not second:
                    improved += 1
                    change = "improved"
                elif not first and second:
                    worsened += 1
                    change = "worsened"
                else:
                    unchanged += 1
                    continue
                if len(samples) < sample_limit:
                    samples.append({"line": line, "change": change})
    return {
        "normalized_id": normalized_id,
        "event_count": left_summary.total,
        "left": _side(left_summary),
        "right": _side(right_summary),
        "improved": improved,
        "worsened": worsened,
        "unchanged": unchanged,
        "samples": samples,
        "omitted_samples": improved + worsened - len(samples),
    }

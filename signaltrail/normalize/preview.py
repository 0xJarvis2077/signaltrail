"""Read-only, bounded diagnosis of a normalization recipe over a raw artifact."""

from typing import Any

from signaltrail.normalize.config import NormalizeConfig, parse_config
from signaltrail.normalize.event import normalize_event
from signaltrail.normalize.service import NormalizeError
from signaltrail.storage import Storage

_MAX_SAMPLES = 1000


def preview(
    store: Storage, raw_id: str, config: NormalizeConfig, sample_limit: int = 20
) -> dict[str, Any]:
    """Evaluate all events without publishing a normalized artifact.

    Both policies report every record's issues, including ``fail``; publication
    still applies the configured policy. Samples contain source line numbers and
    issue field/code pairs, never raw or normalized event values. The number of
    samples is bounded, but counts always cover the entire verified artifact.
    """
    if type(sample_limit) is not int or not 0 <= sample_limit <= _MAX_SAMPLES:
        raise NormalizeError(f"sample_limit must be between 0 and {_MAX_SAMPLES}")
    if not isinstance(config, NormalizeConfig):
        raise NormalizeError("config must be a NormalizeConfig")
    recipe = parse_config(config.as_dict())
    total = accepted = problematic = 0
    counts: dict[str, dict[str, int]] = {}
    samples: list[dict[str, Any]] = []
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
            raise NormalizeError("raw artifact exceeds preview resource limits")
        store.verify(raw_id, "raw")
        source = store.iterate(raw_id, "raw")
        try:
            for line, raw in source:
                total += 1
                if total > store.limits.records:
                    raise NormalizeError("raw artifact exceeds preview record limit")
                issues = normalize_event(raw, line, recipe)["issues"]
                if not issues:
                    accepted += 1
                    continue
                problematic += 1
                for issue in issues:
                    field, code = issue["field"], issue["code"]
                    categories = counts.setdefault(field, {})
                    categories[code] = categories.get(code, 0) + 1
                if len(samples) < sample_limit:
                    samples.append(
                        {
                            "line": line,
                            "issues": [
                                {"field": item["field"], "code": item["code"]}
                                for item in issues
                            ],
                        }
                    )
        finally:
            close = getattr(source, "close", None)
            if callable(close):
                close()
    return {
        "raw_id": raw_id,
        "config": recipe.as_dict(),
        "total": total,
        "accepted": accepted,
        "with_issues": problematic,
        "issue_counts": {
            field: dict(sorted(codes.items()))
            for field, codes in sorted(counts.items())
        },
        "samples": samples,
        "samples_truncated": problematic > len(samples),
    }

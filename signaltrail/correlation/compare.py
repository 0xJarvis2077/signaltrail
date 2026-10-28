"""Compare two window partitions without revealing event or entity values."""

import hashlib
from collections import Counter
from contextlib import closing
from copy import deepcopy
from typing import Any

from signaltrail.correlation.config import CorrelationConfig
from signaltrail.correlation.engine import CorrelationEngine
from signaltrail.correlation.report import _config, _limit, _records
from signaltrail.correlation.service import CorrelationServiceError
from signaltrail.quality.report import quality_report
from signaltrail.storage import Artifact, Storage
from signaltrail.storage.encoding import json_bytes

_MAX_ROWS = 100_000


def _bounded_header(store: Storage, artifact_id: str, kind: str) -> Artifact:
    """Check all lineage sizes before expensive semantic replays begin."""
    header = store.get(artifact_id, kind)
    if (
        type(header.record_count) is not int
        or header.record_count < 0
        or header.record_count > min(_MAX_ROWS, store.limits.records)
        or type(header.byte_count) is not int
        or header.byte_count < 0
        or header.byte_count > store.limits.total_bytes
    ):
        raise CorrelationServiceError("correlation comparison input budget exceeded")
    return header


def _index(
    groups: list[tuple[int, dict[str, Any]]],
) -> tuple[dict[int, int], list[int]]:
    """Map each accepted source line to one group under a bounded budget."""
    by_line: dict[int, int] = {}
    sizes = []
    for index, (_first, group) in enumerate(groups):
        lines = group["source_lines"]
        sizes.append(len(lines))
        for line in lines:
            if line in by_line:
                raise CorrelationServiceError(
                    "correlation groups have overlapping source lines"
                )
            if len(by_line) >= _MAX_ROWS:
                raise CorrelationServiceError(
                    "correlation comparison row budget exceeded"
                )
            by_line[line] = index
    return by_line, sizes


def _summary(
    config: CorrelationConfig, groups: list[tuple[int, dict[str, Any]]]
) -> dict[str, Any]:
    sizes = Counter(len(group["source_lines"]) for _, group in groups)
    return {
        "config_sha256": hashlib.sha256(json_bytes(config.as_dict())).hexdigest(),
        "group_count": len(groups),
        "window_count": len({group["window_start"] for _, group in groups}),
        "group_size_distribution": [
            {"size": size, "groups": count} for size, count in sorted(sizes.items())
        ],
    }


def compare_correlation(
    store: Storage,
    validated_id: str,
    left: CorrelationConfig,
    right: CorrelationConfig,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Compare partitions of accepted source lines in a verified snapshot.

    A left group is split when it overlaps more than one right group; a right
    group is merged when it overlaps more than one left group. Source lines in
    those groups are counted as split or merged, so a line can count as both.
    A line changes when the membership of its group changes, not merely when
    its window boundary changes. The bounded samples contain only line numbers
    and split/merged booleans; no entity, timestamp, or event value is returned.
    """
    _limit(sample_limit)
    left, right = _config(left), _config(right)
    first, second = CorrelationEngine(left), CorrelationEngine(right)
    with store.read_snapshot():
        validated = _bounded_header(store, validated_id, "validated")
        if validated.parent_id is None:
            raise CorrelationServiceError(
                "validated artifact is missing normalized parent"
            )
        normalized = _bounded_header(store, validated.parent_id, "normalized")
        if normalized.parent_id is None:
            raise CorrelationServiceError("normalized artifact is missing raw parent")
        _bounded_header(store, normalized.parent_id, "raw")
        quality = quality_report(store, validated_id, sample_limit=0)
        if quality["event_count"] > _MAX_ROWS:
            raise CorrelationServiceError("correlation comparison row budget exceeded")
        with closing(_records(store, validated_id, "validated")) as records:
            for line, record in records:
                first.add(line, deepcopy(record))
                second.add(line, deepcopy(record))
        left_groups, right_groups = first.finish(), second.finish()
        left_map, left_sizes = _index(left_groups)
        right_map, right_sizes = _index(right_groups)
        if (
            len(left_map) != quality["accepted"]
            or left_map.keys() != right_map.keys()
            or quality["accepted"] + quality["quarantined"] != quality["event_count"]
        ):
            raise CorrelationServiceError(
                "correlation comparison input totals disagree"
            )
        overlap: dict[tuple[int, int], int] = {}
        left_links: dict[int, set[int]] = {}
        right_links: dict[int, set[int]] = {}
        for line, left_group in left_map.items():
            right_group = right_map[line]
            edge = (left_group, right_group)
            overlap[edge] = overlap.get(edge, 0) + 1
            left_links.setdefault(left_group, set()).add(right_group)
            right_links.setdefault(right_group, set()).add(left_group)
        split = {group for group, links in left_links.items() if len(links) > 1}
        merged = {group for group, links in right_links.items() if len(links) > 1}
        changed_count = split_count = merged_count = 0
        samples: list[dict[str, Any]] = []
        for line in sorted(left_map):
            left_group, right_group = left_map[line], right_map[line]
            shared = overlap[(left_group, right_group)]
            has_split, has_merge = left_group in split, right_group in merged
            split_count += has_split
            merged_count += has_merge
            if shared != left_sizes[left_group] or shared != right_sizes[right_group]:
                changed_count += 1
                if len(samples) < sample_limit:
                    samples.append(
                        {"line": line, "split": has_split, "merged": has_merge}
                    )
        return {
            "validated_id": validated_id,
            "input_events": quality["event_count"],
            "accepted_events": quality["accepted"],
            "quarantined_events": quality["quarantined"],
            "left": _summary(left, left_groups),
            "right": _summary(right, right_groups),
            "changed_events": changed_count,
            "unchanged_events": len(left_map) - changed_count,
            "split_events": split_count,
            "merged_events": merged_count,
            "split_groups": len(split),
            "merged_groups": len(merged),
            "samples": samples,
            "omitted_samples": changed_count - len(samples),
        }

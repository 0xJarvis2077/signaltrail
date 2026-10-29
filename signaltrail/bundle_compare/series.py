"""Compare caller-ordered, independently verified investigation bundles."""

from collections.abc import Sequence
import json
from itertools import islice
from pathlib import Path
import re
from typing import Any

from signaltrail.bundle_compare.comparison import compare_summaries
from signaltrail.bundle_compare.summary import summarize
from signaltrail.delivery.verified import open_verified_bundle

MAX_SERIES_BYTES = 2 * 1024 * 1024
MAX_BUNDLES = 16
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_INTERPRETATION = (
    "caller_ordered; matching_recipes_do_not_establish_population_or_time_period"
)


def _check_size(result: dict[str, Any]) -> None:
    # Match CLI main's JSON options and its trailing newline, measured as UTF-8.
    encoded = json.dumps(
        result, ensure_ascii=False, sort_keys=True, allow_nan=False
    ).encode("utf-8")
    if len(encoded) + 1 > MAX_SERIES_BYTES:
        raise ValueError("series result exceeds byte limit")


def compare_series(
    paths: Sequence[Path], expected_sha256: Sequence[str] | None = None
) -> dict[str, Any]:
    """Compare 2–16 snapshots in caller order, without inferring chronology.

    Pins are either absent or one lowercase SHA-256 per input in the same
    order. Each private verified snapshot is summarized and released before
    the next opens. Matching recipes cannot establish comparable populations,
    time periods, or causal trends. Result category labels may be sensitive.
    No paths, raw events, entities, or configurations are returned.
    """
    if not isinstance(paths, Sequence) or isinstance(paths, (str, bytes)):
        raise ValueError("paths must contain 2 to 16 Path objects")
    frozen_paths = tuple(islice(iter(paths), MAX_BUNDLES + 1))
    if not 2 <= len(frozen_paths) <= MAX_BUNDLES or any(
        not isinstance(path, Path) for path in frozen_paths
    ):
        raise ValueError("paths must contain 2 to 16 Path objects")
    frozen_pins = None
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, Sequence) or isinstance(
            expected_sha256, (str, bytes)
        ):
            raise ValueError("expected SHA-256 values must pin every bundle in order")
        frozen_pins = tuple(islice(iter(expected_sha256), MAX_BUNDLES + 1))
        if len(frozen_pins) != len(frozen_paths) or any(
            not isinstance(value, str) or not _SHA256.fullmatch(value)
            for value in frozen_pins
        ):
            raise ValueError("expected SHA-256 values must pin every bundle in order")

    result: dict[str, Any] = {
        "bundles": [], "comparisons": [], "interpretation": _INTERPRETATION,
    }
    for index, path in enumerate(frozen_paths):
        expected = frozen_pins[index] if frozen_pins is not None else None
        with open_verified_bundle(path, expected) as verified:
            summary = summarize(
                verified.sha256, verified.root_artifact, verified.report, verified.catalog
            )
        result["bundles"].append(summary)
        _check_size(result)
        if index:
            result["comparisons"].append(compare_summaries(result["bundles"][-2], summary))
            _check_size(result)
    return result

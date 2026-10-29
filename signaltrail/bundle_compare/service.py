"""Compare two private, semantically verified bundle snapshots."""

from pathlib import Path
from typing import Any

from signaltrail.bundle_compare.comparison import compare_summaries
from signaltrail.bundle_compare.receipt import read_receipt, same_receipt
from signaltrail.bundle_compare.summary import summarize
from signaltrail.delivery.verified import open_verified_bundle


def compare_bundles(
    left: Path,
    right: Path,
    *,
    left_sha256: str | None = None,
    right_sha256: str | None = None,
) -> dict[str, Any]:
    """Compare caller-ordered bundles after checking both complete lineages.

    The snapshots, not the original paths, are summarized. Expected digests can
    bind each snapshot to bytes obtained through an independent trusted channel;
    absent digests establish only internal consistency, not publisher identity.
    """
    with open_verified_bundle(left, left_sha256) as first:
        with open_verified_bundle(right, right_sha256) as second:
            left_summary = summarize(
                first.sha256, first.root_artifact, first.report, first.catalog
            )
            right_summary = summarize(
                second.sha256, second.root_artifact, second.report, second.catalog
            )
            return compare_summaries(left_summary, right_summary)


def verify_comparison(
    left: Path,
    right: Path,
    receipt: Path,
    *,
    left_sha256: str | None = None,
    right_sha256: str | None = None,
) -> dict[str, Any]:
    """Recompute and compare an earlier JSON result without trusting its claims."""
    supplied = read_receipt(receipt)
    actual = compare_bundles(
        left, right, left_sha256=left_sha256, right_sha256=right_sha256
    )
    if not same_receipt(supplied, actual):
        raise ValueError("comparison receipt does not match the verified bundles")
    return {
        "verified": True,
        "left_sha256": actual["left"]["bundle_sha256"],
        "right_sha256": actual["right"]["bundle_sha256"],
    }

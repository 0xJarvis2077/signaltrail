"""Interpret recipe changes without inferring time, population, or causality."""

from typing import Any

KINDS = ("raw", "normalized", "validated", "correlated", "alerted")


def compare_recipes(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Classify recipe equality through each stage of the processing chain.

    Matching recipes are necessary, but not sufficient, for a meaningful trend:
    neither the time period nor the population of the source is established.
    This function accepts lineage dictionaries that have already been validated.
    """
    changes = {"raw": "not_applicable"}
    compatible = {"raw": True}
    upstream_equal = True
    for kind in KINDS[1:]:
        equal = left[kind]["config_sha256"] == right[kind]["config_sha256"]
        changes[kind] = "equal" if equal else "changed"
        upstream_equal = upstream_equal and equal
        compatible[kind] = upstream_equal
    return {"config_changes": changes, "recipe_compatibility": compatible}

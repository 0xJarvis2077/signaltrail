"""Build and structurally validate canonical, value-free delivery reports.

The report excludes input event and entity values. Artifact metadata includes
complete source descriptors and configurations, however, and those may contain
sensitive field paths, aliases or rule values. Treat reports as sensitive and
review them before sharing. Structural parsing alone is not proof of origin or
correctness: verification must replay the artifacts and compare exact bytes.
"""

import hashlib
import json
import re
from typing import Any

from signaltrail.alerts.report import alert_report
from signaltrail.normalize.config import LEVELS
from signaltrail.storage import Storage

REPORT_VERSION = 1
MAX_REPORT_BYTES = 1024 * 1024
_KINDS = ("raw", "normalized", "validated", "correlated", "alerted")
_ID = re.compile(r"[0-9a-f]{64}\Z")
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_ITEM_KEYS = {"id", "kind", "parent_id", "metadata", "record_count", "byte_count"}
_ALERT_KEYS = {
    "alerted_id",
    "correlated_id",
    "config_sha256",
    "group_count",
    "alert_count",
    "groups_with_alerts",
    "by_rule",
    "by_level",
    "samples",
    "omitted_samples",
}


class DeliveryReportError(ValueError):
    """Report data is invalid, unsupported, or exceeds its resource budget."""


def _encode(value: Any) -> bytes:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise DeliveryReportError(
            "report cannot be encoded as finite UTF-8 JSON"
        ) from exc
    if len(encoded) > MAX_REPORT_BYTES:
        raise DeliveryReportError("delivery report exceeds byte limit")
    return encoded


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DeliveryReportError("report contains duplicate object keys")
        result[key] = value
    return result


def _integer(value: object) -> bool:
    return type(value) is int and 0 <= value <= 2**63 - 1


def _id(value: object) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _parse_int(value: str) -> int:
    # Bound parsing work independently of interpreter-specific integer limits.
    if len(value.lstrip("-")) > 4096:
        raise DeliveryReportError("report integer exceeds parsing limit")
    return int(value)


def _invalid_constant(_: str) -> None:
    raise DeliveryReportError("report contains a non-finite number")


def _validate(report: Any) -> None:
    if not isinstance(report, dict) or set(report) != {
        "report_version",
        "root_artifact",
        "lineage",
        "alerts",
    }:
        raise DeliveryReportError("report has invalid top-level structure")
    if (
        type(report["report_version"]) is not int
        or report["report_version"] != REPORT_VERSION
    ):
        raise DeliveryReportError("unsupported delivery report version")
    if not _id(report["root_artifact"]):
        raise DeliveryReportError("report has invalid root artifact")
    lineage = report["lineage"]
    if not isinstance(lineage, list) or len(lineage) != len(_KINDS):
        raise DeliveryReportError("report has invalid lineage")
    previous: str | None = None
    seen: set[str] = set()
    for index, item in enumerate(lineage):
        if (
            not isinstance(item, dict)
            or set(item) != _ITEM_KEYS
            or not _id(item["id"])
            or item["id"] in seen
            or item["kind"] != _KINDS[index]
            or item["parent_id"] != previous
            or not isinstance(item["metadata"], dict)
            or not _integer(item["record_count"])
            or not _integer(item["byte_count"])
        ):
            raise DeliveryReportError("report has invalid lineage item")
        previous = item["id"]
        seen.add(previous)
    if previous != report["root_artifact"]:
        raise DeliveryReportError("report root does not match lineage")
    alerts = report["alerts"]
    if not isinstance(alerts, dict) or set(alerts) != _ALERT_KEYS:
        raise DeliveryReportError("report has invalid alert summary")
    if alerts["alerted_id"] != previous or alerts["correlated_id"] != lineage[-2]["id"]:
        raise DeliveryReportError("alert summary does not match lineage")
    for key in ("group_count", "alert_count", "groups_with_alerts", "omitted_samples"):
        if not _integer(alerts[key]):
            raise DeliveryReportError("report has invalid alert counts")
    if (
        alerts["group_count"] != lineage[-1]["record_count"]
        or alerts["group_count"] != lineage[-2]["record_count"]
        or alerts["groups_with_alerts"] > alerts["group_count"]
        or alerts["groups_with_alerts"] > alerts["alert_count"]
        or (alerts["alert_count"] > 0 and alerts["groups_with_alerts"] == 0)
        or alerts["alert_count"] > alerts["group_count"] * 64
        or alerts["samples"] != []
        or alerts["omitted_samples"] != alerts["alert_count"]
    ):
        raise DeliveryReportError("report has inconsistent alert counts")
    rule_counts, level_counts = alerts["by_rule"], alerts["by_level"]
    if not isinstance(rule_counts, dict) or not isinstance(level_counts, dict):
        raise DeliveryReportError("report has invalid alert counts")
    if any(
        not isinstance(key, str)
        or not _RULE.fullmatch(key)
        or not _integer(value)
        or value == 0
        for key, value in rule_counts.items()
    ):
        raise DeliveryReportError("report has invalid rule counts")
    if any(
        not isinstance(key, str)
        or key not in LEVELS
        or not _integer(value)
        or value == 0
        for key, value in level_counts.items()
    ):
        raise DeliveryReportError("report has invalid level counts")
    if (
        sum(rule_counts.values()) != alerts["alert_count"]
        or sum(level_counts.values()) != alerts["alert_count"]
    ):
        raise DeliveryReportError("report has inconsistent alert counts")
    config = lineage[-1]["metadata"].get("config")
    if not isinstance(config, dict) or not _id(alerts["config_sha256"]):
        raise DeliveryReportError("report has invalid alert configuration")
    if hashlib.sha256(_encode(config)).hexdigest() != alerts["config_sha256"]:
        raise DeliveryReportError("report alert configuration digest does not match")


def parse_report(data: bytes) -> dict[str, Any]:
    """Validate bounded canonical JSON and internal report/lineage structure.

    This function does not authenticate a report or verify source artifacts;
    callers must independently replay and compare the original report bytes.
    """
    if not isinstance(data, bytes):
        raise DeliveryReportError("report must be UTF-8 bytes")
    if len(data) > MAX_REPORT_BYTES:
        raise DeliveryReportError("delivery report exceeds byte limit")
    try:
        decoded = data.decode("utf-8")
        value = json.loads(
            decoded,
            object_pairs_hook=_unique,
            parse_int=_parse_int,
            parse_constant=_invalid_constant,
        )
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DeliveryReportError("report is not valid UTF-8 JSON") from exc
    if _encode(value) != data:
        raise DeliveryReportError("report is not canonical JSON")
    _validate(value)
    return value


def make_report(store: Storage, alerted_id: str) -> bytes:
    """Replay the complete lineage and return bounded canonical report bytes.

    All reads and semantic checks use one SQLite snapshot. The source workspace
    is not modified; prior-stage replays may use disposable temporary storage.
    """
    with store.read_snapshot():
        summary = alert_report(store, alerted_id, sample_limit=0)
        current = store.verify(alerted_id, "alerted")
        reversed_lineage: list[dict[str, Any]] = []
        for expected in reversed(_KINDS):
            if current.kind != expected:
                raise DeliveryReportError("artifact lineage has an unexpected kind")
            reversed_lineage.append(
                {
                    "id": current.id,
                    "kind": current.kind,
                    "parent_id": current.parent_id,
                    "metadata": current.metadata,
                    "record_count": current.record_count,
                    "byte_count": current.byte_count,
                }
            )
            if expected == "raw":
                if current.parent_id is not None:
                    raise DeliveryReportError("raw artifact has an unexpected parent")
            else:
                if current.parent_id is None:
                    raise DeliveryReportError("artifact lineage is incomplete")
                current = store.get(current.parent_id)
        report = {
            "report_version": REPORT_VERSION,
            "root_artifact": alerted_id,
            "lineage": list(reversed(reversed_lineage)),
            "alerts": summary,
        }
        encoded = _encode(report)
        parse_report(encoded)
        return encoded

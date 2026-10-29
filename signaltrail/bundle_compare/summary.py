"""Summarize a previously verified delivery snapshot without exposing events.

Field names, rule IDs and category labels can themselves be sensitive. Artifact
IDs identify content inside a bundle, not stable row identities across bundles.
This layer checks integrity again, but does not replace the verifier's semantic
replay or authenticate the publisher of a bundle.
"""

import hashlib
import json
import re
import sqlite3
from contextlib import closing
from functools import partial
from pathlib import Path
from typing import Any

from signaltrail.alerts.config import parse_alert_config
from signaltrail.alerts.engine import AlertEngine, _validate_group
from signaltrail.alerts.report import _Summary as AlertSummary
from signaltrail.delivery.report import parse_report
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.report import _Summary as QualitySummary
from signaltrail.quality.rules import _validate_event
from signaltrail.storage.catalog import Limits
from signaltrail.storage.encoding import hash_row, json_bytes, start_hash

_KINDS = ("raw", "normalized", "validated", "correlated", "alerted")
_ID = re.compile(r"[0-9a-f]{64}\Z")
_LIMITS = Limits()


class SummaryError(ValueError):
    """A verified snapshot's report, identity, or stored records are inconsistent."""


def _add_nested(counts: dict[str, dict[str, int]], key: str, code: str) -> None:
    bucket = counts.setdefault(key, {})
    bucket[code] = bucket.get(code, 0) + 1


def _sort_nested(counts: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    return {key: dict(sorted(value.items())) for key, value in sorted(counts.items())}


def _read_artifact(
    connection: sqlite3.Connection, item: dict[str, Any], consume: Any
) -> None:
    row = connection.execute(
        "SELECT kind, parent_id, metadata, record_count, byte_count FROM artifacts WHERE id=?",
        (item["id"],),
    ).fetchone()
    metadata = json_bytes(item["metadata"])
    if len(metadata) > _LIMITS.metadata_bytes or row != (
        item["kind"],
        item["parent_id"],
        metadata.decode("utf-8"),
        item["record_count"],
        item["byte_count"],
    ):
        raise SummaryError("catalog artifact disagrees with report")
    if (
        item["record_count"] > _LIMITS.records
        or item["byte_count"] > _LIMITS.total_bytes
    ):
        raise SummaryError("artifact exceeds resource limit")
    hasher = start_hash(item["kind"], item["parent_id"], metadata)
    count = size = previous = 0
    cursor = connection.execute(
        "SELECT position, source_line, value FROM records WHERE artifact_id=? ORDER BY position",
        (item["id"],),
    )
    try:
        for position, line, value in cursor:
            if (
                type(position) is not int
                or position != count
                or type(line) is not int
                or not previous < line <= 2**63 - 1
                or not isinstance(value, str)
            ):
                raise SummaryError("invalid record ordering or type")
            encoded = value.encode("utf-8")
            size += len(encoded)
            count += 1
            if (
                len(encoded) > _LIMITS.row_bytes
                or size > _LIMITS.total_bytes
                or count > _LIMITS.records
            ):
                raise SummaryError("record exceeds resource limit")
            record = json.loads(value)
            if not isinstance(record, dict) or json_bytes(record) != encoded:
                raise SummaryError("invalid or noncanonical record")
            hash_row(hasher, line, encoded)
            consume(line, record)
            previous = line
    finally:
        cursor.close()
    if (
        count != item["record_count"]
        or size != item["byte_count"]
        or hasher.hexdigest() != item["id"]
    ):
        raise SummaryError("artifact identity or counts disagree")


def summarize(
    bundle_sha256: str, root_artifact: str, report: dict, catalog: Path
) -> dict:
    """Produce bounded aggregate metrics from one independently verified snapshot.

    The catalog must be a private, stable snapshot previously checked by the
    delivery verifier. No writes, event values, entities, or recipes are returned.
    """
    if not isinstance(bundle_sha256, str) or not _ID.fullmatch(bundle_sha256):
        raise SummaryError("bundle SHA-256 must be lowercase hexadecimal")
    if not isinstance(root_artifact, str) or not _ID.fullmatch(root_artifact):
        raise SummaryError("root artifact must be lowercase hexadecimal")
    if not isinstance(catalog, Path) or not isinstance(report, dict):
        raise SummaryError("catalog and report have invalid types")
    try:
        parsed = parse_report(json_bytes(report))
        if parsed["root_artifact"] != root_artifact:
            raise SummaryError("report root does not match snapshot")
        lineage = {}
        for item in parsed["lineage"]:
            kind = item["kind"]
            config = item["metadata"].get("config")
            if kind != "raw" and not isinstance(config, dict):
                raise SummaryError("derived artifact lacks configuration")
            lineage[kind] = {
                "id": item["id"],
                "config_sha256": None
                if kind == "raw"
                else hashlib.sha256(json_bytes(config)).hexdigest(),
            }
        metrics: dict[str, Any] = {
            "raw": {"records": 0},
            "normalized": {"records": 0, "with_issues": 0, "issue_counts": {}},
            "validated": {
                "records": 0,
                "accepted": 0,
                "quarantined": 0,
                "violation_counts": {},
            },
            "correlated": {"groups": 0, "events": 0, "severity_counts": {}},
            "alerted": {
                "groups": 0,
                "alert_count": 0,
                "groups_with_alerts": 0,
                "by_rule": {},
                "by_level": {},
            },
        }
        quality_config = parse_quality_config(
            parsed["lineage"][2]["metadata"]["config"]
        )
        quality = QualitySummary(lineage["normalized"]["id"], quality_config, 0)
        alert_config = parse_alert_config(parsed["lineage"][4]["metadata"]["config"])
        rule_sha256 = {
            "validated": {
                rule.id: hashlib.sha256(json_bytes(rule.as_dict())).hexdigest()
                for rule in sorted(quality_config.rules, key=lambda item: item.id)
            },
            "alerted": {
                rule.id: hashlib.sha256(json_bytes(rule.as_dict())).hexdigest()
                for rule in sorted(alert_config.rules, key=lambda item: item.id)
            },
        }
        alerts = AlertSummary(lineage["correlated"]["id"], alert_config, 0)
        alert_engine = AlertEngine(alert_config)

        def consume(kind: str, line: int, record: dict) -> None:
            metric = metrics[kind]
            if kind == "raw":
                metric["records"] += 1
            elif kind == "normalized":
                _validate_event(record)
                metric["records"] += 1
                metric["with_issues"] += bool(record["issues"])
                for issue in record["issues"]:
                    _add_nested(metric["issue_counts"], issue["field"], issue["code"])
            elif kind == "validated":
                if set(record) != {"status", "event", "violations"}:
                    raise SummaryError("invalid quality record")
                _validate_event(record["event"])
                violations = record["violations"]
                quality.add(line, violations)
                status = record["status"]
                if status != ("quarantined" if violations else "accepted"):
                    raise SummaryError("quality status disagrees with violations")
                metric["records"] += 1
                metric[status] += 1
                for violation in violations:
                    _add_nested(
                        metric["violation_counts"],
                        violation["rule_id"],
                        violation["code"],
                    )
            elif kind == "correlated":
                counts = _validate_group(record)
                metric["groups"] += 1
                metric["events"] += record["count"]
                for level, count in counts.items():
                    metric["severity_counts"][level] = (
                        metric["severity_counts"].get(level, 0) + count
                    )
            else:
                if set(record) != {"group", "alerts"}:
                    raise SummaryError("invalid alerted record")
                if json_bytes(record["alerts"]) != json_bytes(
                    alert_engine.evaluate(record["group"])
                ):
                    raise SummaryError("alert record disagrees with configuration")
                alerts.add(line, record["alerts"])

        uri = catalog.resolve().as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * 1024 * 1024)
            for item in parsed["lineage"]:
                kind = item["kind"]
                _read_artifact(connection, item, partial(consume, kind))
        alert_result = alerts.result()
        alert_result["alerted_id"] = root_artifact
        if alert_result != parsed["alerts"]:
            raise SummaryError("alert metrics disagree with verified report")
        metrics["alerted"] = {
            "groups": alert_result["group_count"],
            "alert_count": alert_result["alert_count"],
            "groups_with_alerts": alert_result["groups_with_alerts"],
            "by_rule": alert_result["by_rule"],
            "by_level": alert_result["by_level"],
        }
        if (
            metrics["raw"]["records"] != metrics["normalized"]["records"]
            or metrics["normalized"]["records"] != metrics["validated"]["records"]
            or metrics["validated"]["accepted"] != metrics["correlated"]["events"]
            or metrics["correlated"]["groups"] != metrics["alerted"]["groups"]
        ):
            raise SummaryError("stage counts disagree")
        metrics["normalized"]["issue_counts"] = _sort_nested(
            metrics["normalized"]["issue_counts"]
        )
        metrics["validated"]["violation_counts"] = _sort_nested(
            metrics["validated"]["violation_counts"]
        )
        metrics["correlated"]["severity_counts"] = dict(
            sorted(metrics["correlated"]["severity_counts"].items())
        )
        return {
            "bundle_sha256": bundle_sha256,
            "root_artifact": root_artifact,
            "lineage": lineage,
            "metrics": metrics,
            "rule_sha256": rule_sha256,
        }
    except SummaryError:
        raise
    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeError,
        OSError,
        sqlite3.Error,
        RecursionError,
    ) as exc:
        raise SummaryError("cannot summarize verified snapshot") from exc

"""Value-free alert preview and semantic report over verified groups."""

import hashlib
import tempfile
from collections.abc import Generator, Iterator
from contextlib import closing
from copy import deepcopy
from itertools import zip_longest
from pathlib import Path
from typing import Any, cast

from signaltrail.alerts.config import AlertConfig, parse_alert_config
from signaltrail.alerts.engine import AlertEngine
from signaltrail.alerts.service import ALERT_VERSION, AlertServiceError
from signaltrail.correlation.report import correlation_report
from signaltrail.normalize.config import LEVELS
from signaltrail.storage import Storage
from signaltrail.storage.encoding import json_bytes

MAX_SAMPLES = 1000
MAX_ALERTS_PER_GROUP = 64


def _limit(value: int) -> None:
    if type(value) is not int or not 0 <= value <= MAX_SAMPLES:
        raise AlertServiceError(f"sample_limit must be between 0 and {MAX_SAMPLES}")


def _config(value: AlertConfig) -> AlertConfig:
    if not isinstance(value, AlertConfig):
        raise AlertServiceError("config must be an AlertConfig")
    return parse_alert_config(value.as_dict())


def _records(
    store: Storage, artifact_id: str, kind: str
) -> Generator[tuple[int, dict[str, Any]], None, None]:
    source = store.iterate(artifact_id, kind)
    try:
        yield from source
    finally:
        close = getattr(source, "close", None)
        if callable(close):
            close()


class _Summary:
    def __init__(self, correlated_id: str, config: AlertConfig, sample_limit: int):
        self.correlated_id = correlated_id
        self.config_sha256 = hashlib.sha256(json_bytes(config.as_dict())).hexdigest()
        self.rule_levels = {rule.id: rule.level for rule in config.rules}
        self.sample_limit = sample_limit
        self.group_count = 0
        self.alert_count = 0
        self.groups_with_alerts = 0
        self.by_rule: dict[str, int] = {}
        self.by_level: dict[str, int] = {}
        self.samples: list[dict[str, Any]] = []

    def add(self, line: int, alerts: list[dict[str, Any]]) -> None:
        if not isinstance(alerts, list) or len(alerts) > MAX_ALERTS_PER_GROUP:
            raise AlertServiceError("invalid or excessive alerts")
        self.group_count += 1
        if alerts:
            self.groups_with_alerts += 1
        seen: set[str] = set()
        for alert in alerts:
            if not isinstance(alert, dict) or set(alert) != {
                "rule_id",
                "level",
                "severity",
                "observed",
                "threshold",
            }:
                raise AlertServiceError("invalid alert")
            rule_id, level = alert["rule_id"], alert["level"]
            if (
                not isinstance(rule_id, str)
                or rule_id in seen
                or rule_id not in self.rule_levels
                or not isinstance(level, str)
                or level not in LEVELS
                or self.rule_levels[rule_id] != level
            ):
                raise AlertServiceError("invalid alert")
            seen.add(rule_id)
            self.alert_count += 1
            self.by_rule[rule_id] = self.by_rule.get(rule_id, 0) + 1
            self.by_level[level] = self.by_level.get(level, 0) + 1
            if len(self.samples) < self.sample_limit:
                self.samples.append({"line": line, "rule_id": rule_id})

    def result(self) -> dict[str, Any]:
        return {
            "correlated_id": self.correlated_id,
            "config_sha256": self.config_sha256,
            "group_count": self.group_count,
            "alert_count": self.alert_count,
            "groups_with_alerts": self.groups_with_alerts,
            "by_rule": dict(sorted(self.by_rule.items())),
            "by_level": dict(sorted(self.by_level.items())),
            "samples": self.samples,
            "omitted_samples": self.alert_count - len(self.samples),
        }


def _placeholder(scratch: Storage) -> str:
    """Construct a verified throwaway lineage before applying the caller's limits."""
    raw = scratch.store_raw([], {"source_sha256": "0" * 64, "source_size": 0})
    normalized = scratch.store("normalized", raw, {}, [])
    validated = scratch.store("validated", normalized, {}, [])
    return scratch.store("correlated", validated, {}, [])


def alert_preview(
    store: Storage,
    correlated_id: str,
    config: AlertConfig,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Evaluate and test-publish in temporary storage without modifying the source.

    The test publication uses the same record, row, total and metadata limits
    as the caller. It proves those bounds for the complete output, not future
    availability of disk space or concurrent write permissions. Only counts,
    source lines and configured rule IDs are returned; event data, entities,
    threshold values and observed values are not included in the summary.
    """
    _limit(sample_limit)
    frozen = _config(config)
    summary = _Summary(correlated_id, frozen, sample_limit)
    with store.read_snapshot():
        correlation_report(store, correlated_id, sample_limit=0)
        engine = AlertEngine(frozen)
        with (
            tempfile.TemporaryDirectory(
                prefix="signaltrail-alert-preview-"
            ) as directory,
            Storage(Path(directory) / "scratch.sqlite") as scratch,
            closing(_records(store, correlated_id, "correlated")) as source,
        ):
            parent = _placeholder(scratch)
            scratch.limits = store.limits

            def assessed() -> Iterator[tuple[int, dict[str, Any]]]:
                for line, group in source:
                    alerts = engine.evaluate(deepcopy(group))
                    summary.add(line, alerts)
                    yield line, {"group": group, "alerts": alerts}

            scratch.store(
                "alerted",
                parent,
                {"alert_version": ALERT_VERSION, "config": frozen.as_dict()},
                assessed(),
            )
    return summary.result()


def alert_report(
    store: Storage, alerted_id: str, sample_limit: int = 20
) -> dict[str, Any]:
    """Verify lineage and all persisted alert decisions before summarizing them.

    Group/alert records are compared by canonical JSON, so numerically equal
    but differently typed forged values do not pass. Every read and replay
    belongs to one SQLite snapshot; no source artifact is published.
    """
    _limit(sample_limit)
    with store.read_snapshot():
        artifact = store.verify(alerted_id, "alerted")
        if artifact.parent_id is None:
            raise AlertServiceError("alerted artifact is missing correlated parent")
        metadata = artifact.metadata
        if (
            set(metadata) != {"alert_version", "config"}
            or type(metadata["alert_version"]) is not int
            or metadata["alert_version"] != ALERT_VERSION
            or not isinstance(metadata["config"], dict)
        ):
            raise AlertServiceError("alerted artifact has invalid metadata")
        frozen = parse_alert_config(metadata["config"])
        correlated_id = artifact.parent_id
        correlation_report(store, correlated_id, sample_limit=0)
        engine = AlertEngine(frozen)
        summary = _Summary(correlated_id, frozen, sample_limit)
        sentinel = object()
        with (
            closing(_records(store, correlated_id, "correlated")) as parents,
            closing(_records(store, alerted_id, "alerted")) as saved,
        ):
            for parent_row, actual_row in zip_longest(
                parents, saved, fillvalue=sentinel
            ):
                if parent_row is sentinel or actual_row is sentinel:
                    raise AlertServiceError(
                        "alert rows do not match correlation groups"
                    )
                line, group = cast(tuple[int, dict[str, Any]], parent_row)
                actual_line, actual = cast(tuple[int, dict[str, Any]], actual_row)
                alerts = engine.evaluate(deepcopy(group))
                expected = {"group": group, "alerts": alerts}
                if line != actual_line or json_bytes(expected) != json_bytes(actual):
                    raise AlertServiceError("alert rows do not match evaluation")
                summary.add(line, alerts)
        result = summary.result()
        result["alerted_id"] = alerted_id
        return result

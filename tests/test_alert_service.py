"""Transactional alert publication and full upstream replay."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.alerts import (
    AlertError,
    AlertServiceError,
    evaluate_alerts,
    parse_alert_config,
    replay_alerts,
)
from signaltrail.correlation import (
    CorrelationServiceError,
    correlate,
    parse_correlation_config,
)
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

SOURCE = {"source_sha256": "a" * 64, "source_size": 123}
NORMALIZE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": "/message",
    "severity_map": {"error": "error", "info": "info"},
    "on_error": "quarantine",
}
QUALITY = {
    "version": 1,
    "rules": [{"id": "require-host", "op": "required", "field": "entity"}],
}
CORRELATE = {"version": 1, "window_seconds": 60}
ALERTS = {
    "version": 1,
    "rules": [
        {"id": "error-count", "severity": "error", "min_count": 2, "level": "critical"},
        {"id": "info-count", "severity": "info", "min_count": 2, "level": "warning"},
    ],
}
BASE = {"time": "2026-01-01T00:00:10Z", "level": "error", "host": "api", "message": "x"}


class AlertServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "catalog.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.config = parse_alert_config(ALERTS)

    def chain(self, rows):
        raw = self.store.store_raw(rows, SOURCE)
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        validated = validate(self.store, normalized, parse_quality_config(QUALITY))
        correlated = correlate(
            self.store, validated, parse_correlation_config(CORRELATE)
        )
        return raw, normalized, validated, correlated

    def ids(self):
        return {artifact.id for artifact in self.store.list_artifacts()}

    def test_full_chain_keeps_groups_and_attaches_only_matching_alerts(self):
        *_, correlated = self.chain(
            [
                (1, BASE),
                (2, {**BASE, "time": "2026-01-01T00:00:20Z"}),
                (3, {**BASE, "host": "worker", "level": "info"}),
                (4, {**BASE, "host": "quarantined", "level": "unknown"}),
            ]
        )
        alerted = evaluate_alerts(self.store, correlated, self.config)
        header = self.store.verify(alerted, "alerted")
        self.assertEqual(header.parent_id, correlated)
        self.assertEqual(
            header.metadata, {"alert_version": 1, "config": self.config.as_dict()}
        )
        rows = list(self.store.iterate(alerted))
        parents = list(self.store.iterate(correlated))
        self.assertEqual([line for line, _ in rows], [1, 3])
        self.assertEqual(
            [row["group"] for _, row in rows], [group for _, group in parents]
        )
        self.assertEqual(
            rows[0][1]["alerts"],
            [
                {
                    "rule_id": "error-count",
                    "level": "critical",
                    "severity": "error",
                    "observed": 2,
                    "threshold": 2,
                }
            ],
        )
        self.assertEqual(rows[1][1]["alerts"], [])

    def test_empty_input_idempotency_and_different_recipe(self):
        *_, empty = self.chain([])
        result = evaluate_alerts(self.store, empty, self.config)
        self.assertEqual(list(self.store.iterate(result)), [])
        self.assertTrue(replay_alerts(self.store, result)["matched"])
        *_, correlated = self.chain([(1, BASE)])
        result = evaluate_alerts(self.store, correlated, self.config)
        self.assertEqual(result, evaluate_alerts(self.store, correlated, self.config))
        other = parse_alert_config(
            {
                "version": 1,
                "rules": [
                    {
                        "id": "one-error",
                        "severity": "error",
                        "min_count": 1,
                        "level": "error",
                    },
                ],
            }
        )
        self.assertNotEqual(result, evaluate_alerts(self.store, correlated, other))

    def test_wrong_or_missing_parent_fails_without_publication(self):
        raw, normalized, validated, _ = self.chain([])
        before = self.ids()
        for parent in (raw, normalized, validated):
            with (
                self.subTest(parent=parent),
                self.assertRaisesRegex(InvalidArtifact, "expected correlated"),
            ):
                evaluate_alerts(self.store, parent, self.config)
        with self.assertRaises(ArtifactNotFound):
            evaluate_alerts(self.store, "f" * 64, self.config)
        self.assertEqual(self.ids(), before)

    def test_parent_kind_is_checked_inside_write_transaction(self):
        *_, correlated = self.chain([])
        checks = []
        original = self.store.verify

        def observe(artifact_id, expected_kind=None):
            checks.append((expected_kind, self.store._connection.in_transaction))
            return original(artifact_id, expected_kind)

        with patch.object(self.store, "verify", observe):
            evaluate_alerts(self.store, correlated, self.config)
        self.assertIn(("correlated", True), checks)

    def test_engine_exception_rolls_back_all_group_assessments(self):
        *_, correlated = self.chain([(1, BASE), (2, {**BASE, "host": "worker"})])
        before = self.ids()
        with (
            patch(
                "signaltrail.alerts.service.AlertEngine.evaluate",
                side_effect=[[], AlertError("rule budget exceeded")],
            ),
            self.assertRaisesRegex(AlertError, "rule budget exceeded"),
        ):
            evaluate_alerts(self.store, correlated, self.config)
        self.assertEqual(self.ids(), before)

    def test_hash_valid_forged_correlation_is_rejected_without_exposing_values(self):
        private_host = "sensitive-hostname"
        _, _, validated, correlated = self.chain([(1, {**BASE, "host": private_host})])
        originals = list(self.store.iterate(correlated))
        original = originals[0][1]
        forged = self.store.store(
            "correlated",
            validated,
            {
                "correlation_version": 1,
                "config": parse_correlation_config(CORRELATE).as_dict(),
            },
            [(1, {**original, "count": 99})],
        )
        before = self.ids()
        with self.assertRaises(CorrelationServiceError) as caught:
            evaluate_alerts(self.store, forged, self.config)
        self.assertNotIn(private_host, str(caught.exception))
        self.assertEqual(self.ids(), before)

    def test_corrupted_ancestor_is_rejected(self):
        raw, _, _, correlated = self.chain([(1, BASE)])
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE records SET value=? WHERE artifact_id=?", ("{}", raw))
        with self.assertRaises(ArtifactCorrupt):
            evaluate_alerts(self.store, correlated, self.config)

    def test_evaluator_cannot_modify_saved_group(self):
        *_, correlated = self.chain([(1, BASE)])
        originals = list(self.store.iterate(correlated))

        def destructive(group):
            group["entity"] = "changed"
            return []

        with patch(
            "signaltrail.alerts.service.AlertEngine.evaluate", side_effect=destructive
        ):
            alerted = evaluate_alerts(self.store, correlated, self.config)
        rows = list(self.store.iterate(alerted))
        self.assertEqual(rows[0][1]["group"], originals[0][1])

    def test_replay_checks_real_chain_and_detects_forged_alerts_without_writes(self):
        *_, correlated = self.chain([(1, BASE)])
        alerted = evaluate_alerts(self.store, correlated, self.config)
        forged = self.store.store(
            "alerted",
            correlated,
            {
                "alert_version": 1,
                "config": self.config.as_dict(),
            },
            [(1, {"group": {}, "alerts": []})],
        )
        before_ids = self.ids()
        before_changes = self.store._connection.total_changes
        report = replay_alerts(self.store, alerted)
        self.assertEqual(
            report,
            {
                "alerted_id": alerted,
                "correlated_id": correlated,
                "replayed_id": alerted,
                "matched": True,
            },
        )
        self.assertFalse(replay_alerts(self.store, forged)["matched"])
        self.assertEqual(self.ids(), before_ids)
        self.assertEqual(self.store._connection.total_changes, before_changes)

    def test_replay_checks_version_and_cleans_scratch_on_exception(self):
        *_, correlated = self.chain([(1, BASE)])
        invalid = self.store.store(
            "alerted",
            correlated,
            {
                "alert_version": 2,
                "config": self.config.as_dict(),
            },
            [],
        )
        with self.assertRaisesRegex(AlertServiceError, "invalid metadata"):
            replay_alerts(self.store, invalid)
        alerted = evaluate_alerts(self.store, correlated, self.config)
        paths = []
        tempdir = tempfile.TemporaryDirectory

        def capture(*args, **kwargs):
            directory = tempdir(*args, **kwargs)
            if kwargs.get("prefix") == "signaltrail-alert-replay-":
                paths.append(Path(directory.name))
            return directory

        with (
            patch("signaltrail.alerts.service.tempfile.TemporaryDirectory", capture),
            patch(
                "signaltrail.alerts.service.evaluate_alerts",
                side_effect=RuntimeError("replay error"),
            ),
            self.assertRaisesRegex(RuntimeError, "replay error"),
        ):
            replay_alerts(self.store, alerted)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())

    def test_replay_keeps_a_single_snapshot_during_concurrent_change(self):
        raw, _, _, correlated = self.chain([(1, BASE)])
        alerted = evaluate_alerts(self.store, correlated, self.config)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal"
            )
        from signaltrail.alerts import service

        original = service.correlation_report
        changed = False

        def competing_report(store, artifact_id, sample_limit=20):
            nonlocal changed
            if not changed:
                changed = True
                with closing(sqlite3.connect(self.path)) as conn, conn:
                    conn.execute(
                        "UPDATE records SET value=? WHERE artifact_id=?", ("{}", raw)
                    )
            return original(store, artifact_id, sample_limit)

        with patch("signaltrail.alerts.service.correlation_report", competing_report):
            self.assertTrue(replay_alerts(self.store, alerted)["matched"])
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(alerted)

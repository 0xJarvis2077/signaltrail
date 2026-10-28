"""Transactional correlation publication and replay of the full parent chain."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.correlation import (
    CorrelationError,
    CorrelationServiceError,
    correlate,
    parse_correlation_config,
    replay_correlation,
)
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import QualityServiceError, parse_quality_config, validate
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

RAW_METADATA = {"source_sha256": "c" * 64, "source_size": 123}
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
    "rules": [
        {"id": "required-entity", "op": "required", "field": "entity"},
    ],
}
CORRELATE = {"version": 1, "window_seconds": 60}
BASE_EVENT = {
    "time": "2026-01-01T00:00:10Z",
    "level": "info",
    "host": "api",
    "message": "started",
}


class CorrelationServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "catalog.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.config = parse_correlation_config(CORRELATE)

    def chain(self, rows):
        raw = self.store.store_raw(rows, RAW_METADATA)
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        validated = validate(self.store, normalized, parse_quality_config(QUALITY))
        return raw, normalized, validated

    def ids(self):
        return {item.id for item in self.store.list_artifacts()}

    def test_full_chain_groups_accepted_events_and_excludes_quarantined(self):
        _, _, validated = self.chain(
            [
                (1, BASE_EVENT),
                (3, {**BASE_EVENT, "time": "2026-01-01T00:00:50Z", "level": "error"}),
                (4, {**BASE_EVENT, "time": "2026-01-01T00:01:00Z"}),
                (7, {**BASE_EVENT, "host": "worker", "level": "unknown"}),
                (9, {**BASE_EVENT, "host": "worker"}),
            ]
        )
        result = correlate(self.store, validated, self.config)
        header = self.store.verify(result, "correlated")
        self.assertEqual(header.parent_id, validated)
        self.assertEqual(
            header.metadata, {"correlation_version": 1, "config": self.config.as_dict()}
        )
        groups = list(self.store.iterate(result, "correlated"))
        self.assertEqual([line for line, _ in groups], [1, 4, 9])
        self.assertEqual(
            groups[0][1],
            {
                "entity": "api",
                "window_start": "2026-01-01T00:00:00.000000Z",
                "window_end": "2026-01-01T00:01:00.000000Z",
                "count": 2,
                "severity_counts": {"error": 1, "info": 1},
                "source_lines": [1, 3],
            },
        )
        self.assertEqual(groups[1][1]["source_lines"], [4])
        self.assertEqual(groups[2][1]["source_lines"], [9])

    def test_empty_input_and_idempotency_and_config_identity(self):
        _, _, empty = self.chain([])
        result = correlate(self.store, empty, self.config)
        self.assertEqual(list(self.store.iterate(result)), [])
        self.assertTrue(replay_correlation(self.store, result)["matched"])
        _, _, validated = self.chain([(1, BASE_EVENT)])
        result = correlate(self.store, validated, self.config)
        self.assertEqual(result, correlate(self.store, validated, self.config))
        other = correlate(
            self.store,
            validated,
            parse_correlation_config(
                {
                    "version": 1,
                    "window_seconds": 120,
                }
            ),
        )
        self.assertNotEqual(result, other)

    def test_missing_and_wrong_kind_parent_fail_without_publication(self):
        raw, normalized, _ = self.chain([])
        before = self.ids()
        for parent in (raw, normalized):
            with (
                self.subTest(parent=parent),
                self.assertRaisesRegex(InvalidArtifact, "expected validated"),
            ):
                correlate(self.store, parent, self.config)
        with self.assertRaises(ArtifactNotFound):
            correlate(self.store, "f" * 64, self.config)
        self.assertEqual(self.ids(), before)

    def test_quality_validation_is_inside_publication_transaction(self):
        _, _, validated = self.chain([])
        checks = []
        original = self.store.verify

        def observe(artifact_id, expected_kind=None):
            checks.append((expected_kind, self.store._connection.in_transaction))
            return original(artifact_id, expected_kind)

        with patch.object(self.store, "verify", observe):
            correlate(self.store, validated, self.config)
        self.assertIn(("validated", True), checks)

    def test_engine_exception_rolls_back_all_groups(self):
        _, _, validated = self.chain(
            [(1, BASE_EVENT), (2, {**BASE_EVENT, "host": "worker"})]
        )
        before = self.ids()
        with (
            patch(
                "signaltrail.correlation.service.CorrelationEngine.add",
                side_effect=[None, CorrelationError("group budget exceeded")],
            ),
            self.assertRaisesRegex(CorrelationError, "group budget exceeded"),
        ):
            correlate(self.store, validated, self.config)
        self.assertEqual(self.ids(), before)

    def test_corrupt_raw_or_forged_quality_decision_is_rejected(self):
        raw, normalized, validated = self.chain([(1, BASE_EVENT)])
        rows = list(self.store.iterate(normalized))
        source = rows[0][1]
        forged = self.store.store(
            "validated",
            normalized,
            {
                "quality_version": 1,
                "config": parse_quality_config(QUALITY).as_dict(),
            },
            [
                (
                    1,
                    {
                        "status": "quarantined",
                        "event": source,
                        "violations": [
                            {
                                "rule_id": "fake",
                                "field": "entity",
                                "code": "required",
                            }
                        ],
                    },
                )
            ],
        )
        before = self.ids()
        with self.assertRaises(QualityServiceError):
            correlate(self.store, forged, self.config)
        self.assertEqual(self.ids(), before)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE records SET value=? WHERE artifact_id=?", ("{}", raw))
        with self.assertRaises(ArtifactCorrupt):
            correlate(self.store, validated, self.config)

    def test_hash_valid_but_forged_normalization_is_rejected(self):
        secret = "private-invalid-time"
        raw = self.store.store_raw([(1, {**BASE_EVENT, "time": secret})], RAW_METADATA)
        fake_event = {
            "timestamp": "2026-01-01T00:00:10.000000Z",
            "severity": "info",
            "entity": "api",
            "message": "started",
            "issues": [],
        }
        normalized = self.store.store(
            "normalized",
            raw,
            {
                "normalizer_version": 1,
                "config": parse_config(NORMALIZE).as_dict(),
            },
            [(1, fake_event)],
        )
        validated = self.store.store(
            "validated",
            normalized,
            {
                "quality_version": 1,
                "config": parse_quality_config(QUALITY).as_dict(),
            },
            [(1, {"status": "accepted", "event": fake_event, "violations": []})],
        )
        before = self.ids()
        with self.assertRaises(QualityServiceError) as caught:
            correlate(self.store, validated, self.config)
        self.assertNotIn(secret, str(caught.exception))
        self.assertEqual(self.ids(), before)

    def test_replay_matches_real_chain_detects_forgery_and_keeps_source_readonly(self):
        _, _, validated = self.chain([(1, BASE_EVENT)])
        correlated = correlate(self.store, validated, self.config)
        forged = self.store.store(
            "correlated",
            validated,
            {
                "correlation_version": 1,
                "config": self.config.as_dict(),
            },
            [(1, {"made_up": True})],
        )
        before = self.ids()
        report = replay_correlation(self.store, correlated)
        self.assertEqual(
            report,
            {
                "correlated_id": correlated,
                "validated_id": validated,
                "replayed_id": correlated,
                "matched": True,
            },
        )
        self.assertFalse(replay_correlation(self.store, forged)["matched"])
        self.assertEqual(self.ids(), before)

    def test_replay_rejects_unknown_version_and_cleans_scratch_on_exception(self):
        _, _, validated = self.chain([(1, BASE_EVENT)])
        invalid = self.store.store(
            "correlated",
            validated,
            {
                "correlation_version": 2,
                "config": self.config.as_dict(),
            },
            [],
        )
        with self.assertRaisesRegex(CorrelationServiceError, "invalid metadata"):
            replay_correlation(self.store, invalid)
        correlated = correlate(self.store, validated, self.config)
        paths = []
        tempdir = tempfile.TemporaryDirectory

        def capture(*args, **kwargs):
            directory = tempdir(*args, **kwargs)
            if kwargs.get("prefix") == "signaltrail-correlation-replay-":
                paths.append(Path(directory.name))
            return directory

        with (
            patch(
                "signaltrail.correlation.service.tempfile.TemporaryDirectory", capture
            ),
            patch(
                "signaltrail.correlation.service.correlate",
                side_effect=RuntimeError("replay error"),
            ),
            self.assertRaisesRegex(RuntimeError, "replay error"),
        ):
            replay_correlation(self.store, correlated)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())

"""Transactional quality publication across real raw and normalized artifacts."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import QualityError, QualityServiceError, parse_quality_config
from signaltrail.quality import service as quality_service
from signaltrail.quality.report import quality_preview, quality_report
from signaltrail.quality.service import replay_validation, validate
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

RAW_METADATA = {"source_sha256": "a" * 64, "source_size": 123}
NORMALIZER = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/entity",
    "message": "/message",
    "severity_map": {"error": "error", "info": "info"},
    "on_error": "quarantine",
}
RULES = {
    "version": 1,
    "rules": [
        {"id": "entity-required", "op": "required", "field": "entity"},
        {"id": "event-key", "op": "unique", "fields": ["entity", "timestamp"]},
    ],
}
VALID = {
    "time": "2026-01-01T00:00:00Z",
    "level": "error",
    "entity": "api",
    "message": "started",
}


class QualityServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "catalog.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.config = parse_quality_config(RULES)

    def chain(self, records):
        raw = self.store.store_raw(records, RAW_METADATA)
        normalized = normalize(self.store, raw, parse_config(NORMALIZER))
        return raw, normalized

    def artifact_ids(self):
        return {item.id for item in self.store.list_artifacts()}

    def test_end_to_end_retains_all_rows_and_detects_duplicates_and_upstream_issues(
        self,
    ):
        _, normalized = self.chain(
            [
                (2, VALID),
                (4, {**VALID, "message": "same event key"}),
                (6, {**VALID, "time": "not-a-timestamp", "entity": ""}),
            ]
        )
        validated = validate(self.store, normalized, self.config)
        header = self.store.verify(validated, "validated")
        self.assertEqual(header.parent_id, normalized)
        self.assertEqual(
            header.metadata, {"quality_version": 1, "config": self.config.as_dict()}
        )
        records = list(self.store.iterate(validated, "validated"))
        self.assertEqual([line for line, _ in records], [2, 4, 6])
        first, duplicate, damaged = [record for _, record in records]
        self.assertEqual(first["status"], "accepted")
        self.assertEqual(first["violations"], [])
        self.assertEqual(duplicate["status"], "quarantined")
        self.assertIn(
            {"rule_id": "event-key", "field": "entity,timestamp", "code": "duplicate"},
            duplicate["violations"],
        )
        self.assertEqual(damaged["status"], "quarantined")
        self.assertEqual(
            damaged["event"]["issues"],
            [{"field": "timestamp", "code": "invalid_timestamp"}],
        )
        self.assertIn(
            {
                "rule_id": "normalization",
                "field": "timestamp",
                "code": "invalid_timestamp",
            },
            damaged["violations"],
        )
        self.assertIn(
            {"rule_id": "entity-required", "field": "entity", "code": "required"},
            damaged["violations"],
        )
        # The event stored by quality is exactly the M2 artifact's event.
        self.assertEqual(
            [value["event"] for _, value in records],
            [value for _, value in self.store.iterate(normalized)],
        )

    def test_empty_input_has_a_valid_empty_artifact(self):
        _, normalized = self.chain([])
        validated = validate(self.store, normalized, self.config)
        self.assertEqual(self.store.verify(validated).record_count, 0)
        self.assertEqual(list(self.store.iterate(validated)), [])
        self.assertTrue(replay_validation(self.store, validated)["matched"])

    def test_identical_work_is_idempotent_and_config_changes_identity(self):
        _, normalized = self.chain([(1, VALID)])
        first = validate(self.store, normalized, self.config)
        self.assertEqual(first, validate(self.store, normalized, self.config))
        other = parse_quality_config(
            {
                "version": 1,
                "rules": [
                    {"id": "require-message", "op": "required", "field": "message"},
                ],
            }
        )
        self.assertNotEqual(first, validate(self.store, normalized, other))

    def test_wrong_or_missing_parent_is_rejected_and_nothing_is_published(self):
        raw, _ = self.chain([])
        before = self.artifact_ids()
        with self.assertRaisesRegex(InvalidArtifact, "expected normalized"):
            validate(self.store, raw, self.config)
        with self.assertRaises(ArtifactNotFound):
            validate(self.store, "f" * 64, self.config)
        self.assertEqual(self.artifact_ids(), before)

    def test_parent_kind_is_checked_with_write_transaction_active(self):
        _, normalized = self.chain([])
        checks = []
        original = self.store.verify

        def observe(artifact_id, expected_kind=None):
            checks.append((expected_kind, self.store._connection.in_transaction))
            return original(artifact_id, expected_kind)

        with patch.object(self.store, "verify", observe):
            validate(self.store, normalized, self.config)
        self.assertIn(("normalized", True), checks)

    def test_invalid_event_or_evaluator_exception_rolls_back(self):
        _, normalized = self.chain([(1, VALID), (2, {**VALID, "entity": "worker"})])
        before = self.artifact_ids()
        with (
            patch(
                "signaltrail.quality.service.QualityEvaluator.check",
                side_effect=[[], QualityError("budget exceeded")],
            ),
            self.assertRaisesRegex(QualityError, "budget exceeded"),
        ):
            validate(self.store, normalized, self.config)
        self.assertEqual(self.artifact_ids(), before)
        raw = self.store.get(normalized).parent_id
        malformed = self.store.store(
            "normalized", raw, {}, [(1, {"not": "a normalized event"})]
        )
        before = self.artifact_ids()
        # This fabricated parent lacks the saved M2 recipe and is rejected
        # before its malformed row can reach the quality evaluator.
        with self.assertRaises(ValueError):
            validate(self.store, malformed, self.config)
        self.assertEqual(self.artifact_ids(), before)

    def test_corruption_of_input_or_ancestor_is_detected(self):
        raw, normalized = self.chain([(1, VALID)])
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE records SET value=? WHERE artifact_id=?", ("{}", raw))
        with self.assertRaises(ArtifactCorrupt):
            validate(self.store, normalized, self.config)

    def test_evaluator_cannot_mutate_the_stored_source_event(self):
        _, normalized = self.chain([(1, VALID)])
        normalized_events = list(self.store.iterate(normalized))
        expected = normalized_events[0][1]

        def destructive_check(event):
            event["entity"] = "changed"
            return []

        with patch(
            "signaltrail.quality.service.QualityEvaluator.check",
            side_effect=destructive_check,
        ):
            validated = validate(self.store, normalized, self.config)
        validated_events = list(self.store.iterate(validated))
        self.assertEqual(validated_events[0][1]["event"], expected)

    def test_replay_matches_without_modifying_original_and_detects_forged_output(self):
        _, normalized = self.chain([(1, VALID)])
        validated = validate(self.store, normalized, self.config)
        forged = self.store.store(
            "validated",
            normalized,
            {
                "quality_version": 1,
                "config": self.config.as_dict(),
            },
            [(1, {"status": "accepted", "event": {}, "violations": []})],
        )
        before = self.artifact_ids()
        self.assertTrue(replay_validation(self.store, validated)["matched"])
        self.assertFalse(replay_validation(self.store, forged)["matched"])
        self.assertEqual(self.artifact_ids(), before)

    def test_replay_rejects_unknown_engine_and_cleans_temporary_catalog_on_error(self):
        _, normalized = self.chain([(1, VALID)])
        old = self.store.store(
            "validated",
            normalized,
            {
                "quality_version": 2,
                "config": self.config.as_dict(),
            },
            [],
        )
        with self.assertRaisesRegex(QualityServiceError, "unsupported quality engine"):
            replay_validation(self.store, old)
        validated = validate(self.store, normalized, self.config)
        paths = []
        tempdir = tempfile.TemporaryDirectory

        def capture(*args, **kwargs):
            directory = tempdir(*args, **kwargs)
            if kwargs.get("prefix") == "signaltrail-quality-replay-":
                paths.append(Path(directory.name))
            return directory

        with (
            patch("signaltrail.quality.service.tempfile.TemporaryDirectory", capture),
            patch(
                "signaltrail.quality.service.validate",
                side_effect=RuntimeError("replay error"),
            ),
            self.assertRaisesRegex(RuntimeError, "replay error"),
        ):
            replay_validation(self.store, validated)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())

    def test_forged_normalization_is_rejected_across_quality_operations(self):
        sensitive = "private-raw-timestamp"
        raw = self.store.store_raw([(1, {**VALID, "time": sensitive})], RAW_METADATA)
        forged_event = {
            "timestamp": "2026-01-01T00:00:00.000000Z",
            "severity": "error",
            "entity": "api",
            "message": "started",
            "issues": [],
        }
        forged = self.store.store(
            "normalized",
            raw,
            {
                "normalizer_version": 1,
                "config": parse_config(NORMALIZER).as_dict(),
            },
            [(1, forged_event)],
        )
        # Both artifacts have valid content identities but the forged M2 row
        # cannot be reproduced from its actual raw input.
        validated = self.store.store(
            "validated",
            forged,
            {
                "quality_version": 1,
                "config": self.config.as_dict(),
            },
            [(1, {"status": "accepted", "event": forged_event, "violations": []})],
        )
        before = self.artifact_ids()
        checks = (
            lambda: validate(self.store, forged, self.config),
            lambda: quality_preview(self.store, forged, self.config),
            lambda: quality_report(self.store, validated),
            lambda: replay_validation(self.store, validated),
        )
        for check in checks:
            with (
                self.subTest(check=check),
                self.assertRaises(QualityServiceError) as caught,
            ):
                check()
            self.assertIn("normalization replay", str(caught.exception))
            self.assertNotIn(sensitive, str(caught.exception))
        self.assertEqual(self.artifact_ids(), before)

    def test_preview_replays_and_reads_the_same_snapshot_during_concurrent_write(self):
        raw, normalized = self.chain([(1, VALID)])
        with closing(sqlite3.connect(self.path)) as connection, connection:
            self.assertEqual(
                connection.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal"
            )
        original = quality_service.replay_normalization
        changed = False

        def competing_replay(store, artifact_id):
            nonlocal changed
            if not changed:
                changed = True
                with closing(sqlite3.connect(self.path)) as connection, connection:
                    connection.execute(
                        "UPDATE records SET value=? WHERE artifact_id=?", ("{}", raw)
                    )
            return original(store, artifact_id)

        with patch(
            "signaltrail.quality.service.replay_normalization", competing_replay
        ):
            result = quality_preview(self.store, normalized, self.config)
        self.assertEqual((result["accepted"], result["quarantined"]), (1, 0))
        # A fresh snapshot observes the concurrent corruption rather than
        # claiming the earlier in-flight assessment applied to the new data.
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(normalized)

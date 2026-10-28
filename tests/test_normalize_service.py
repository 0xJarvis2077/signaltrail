"""End-to-end normalization publication, provenance, and replay tests."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.normalize import (
    NormalizeError,
    normalize,
    parse_config,
    replay_normalization,
)
from signaltrail.storage import (
    ArtifactCorrupt,
    ArtifactNotFound,
    InvalidArtifact,
    Storage,
)

SOURCE = {"source_sha256": "a" * 64, "source_size": 123}
RECIPE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/source",
    "message": "/message",
    "severity_map": {"ERROR": "error", "INFO": "info"},
    "on_error": "quarantine",
}
VALID = {
    "time": "2026-01-01T01:02:03+01:00",
    "level": "ERROR",
    "source": "api",
    "message": "started",
}


class NormalizeServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "catalog.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)
        self.config = parse_config(RECIPE)

    def raw(self, records):
        return self.store.store_raw(records, SOURCE)

    def artifact_ids(self):
        return {artifact.id for artifact in self.store.list_artifacts()}

    def test_publication_preserves_lines_config_and_partial_errors(self):
        raw = self.raw(
            [
                (2, VALID),
                (
                    5,
                    {
                        "time": None,
                        "level": "BOGUS",
                        "source": "worker",
                        "message": "bad",
                    },
                ),
            ]
        )
        normalized = normalize(self.store, raw, self.config)
        header = self.store.verify(normalized, "normalized")
        self.assertEqual(header.parent_id, raw)
        self.assertEqual(
            header.metadata, {"normalizer_version": 1, "config": self.config.as_dict()}
        )
        records = list(self.store.iterate(normalized, "normalized"))
        self.assertEqual([line for line, _ in records], [2, 5])
        self.assertEqual(
            records[0][1],
            {
                "timestamp": "2026-01-01T00:02:03.000000Z",
                "severity": "error",
                "entity": "api",
                "message": "started",
                "issues": [],
            },
        )
        self.assertEqual(
            records[1][1]["issues"],
            [
                {"field": "timestamp", "code": "null"},
                {"field": "severity", "code": "unknown_severity"},
            ],
        )

    def test_same_input_and_recipe_are_idempotent_and_config_changes_identity(self):
        raw = self.raw([(1, VALID)])
        first = normalize(self.store, raw, self.config)
        self.assertEqual(first, normalize(self.store, raw, self.config))
        other = normalize(self.store, raw, parse_config({**RECIPE, "message": None}))
        self.assertNotEqual(first, other)
        self.assertEqual(len(self.artifact_ids()), 3)

    def test_fail_mode_rolls_back_every_record_and_does_not_leak_values(self):
        raw = self.raw([(1, VALID), (3, {**VALID, "time": "sensitive-bad-time"})])
        before = self.artifact_ids()
        strict = parse_config({**RECIPE, "on_error": "fail"})
        with self.assertRaises(NormalizeError) as caught:
            normalize(self.store, raw, strict)
        self.assertIn("line 3", str(caught.exception))
        self.assertIn("invalid_timestamp", str(caught.exception))
        self.assertNotIn("sensitive-bad-time", str(caught.exception))
        self.assertEqual(self.artifact_ids(), before)

    def test_non_raw_parent_is_rejected_inside_write_even_when_empty(self):
        raw = self.raw([])
        child = self.store.store("normalized", raw, {}, [])
        before = self.artifact_ids()
        with self.assertRaisesRegex(InvalidArtifact, "expected raw"):
            normalize(self.store, child, self.config)
        self.assertEqual(self.artifact_ids(), before)

    def test_raw_type_is_checked_inside_publication_transaction(self):
        raw = self.raw([])
        observations = []
        original = self.store.verify

        def observe(artifact_id, expected_kind=None):
            observations.append((expected_kind, self.store._connection.in_transaction))
            return original(artifact_id, expected_kind)

        with patch.object(self.store, "verify", observe):
            normalize(self.store, raw, self.config)
        self.assertIn(("raw", True), observations)

    def test_missing_or_corrupt_parent_is_rejected(self):
        with self.assertRaises(ArtifactNotFound):
            normalize(self.store, "f" * 64, self.config)
        raw = self.raw([(1, VALID)])
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE records SET value=? WHERE artifact_id=?", ("{}", raw))
        with self.assertRaises(ArtifactCorrupt):
            normalize(self.store, raw, self.config)
        self.assertEqual(self.artifact_ids(), {raw})

    def test_replay_matches_without_publishing_in_source(self):
        raw = self.raw([(1, VALID)])
        normalized = normalize(self.store, raw, self.config)
        before = self.artifact_ids()
        result = replay_normalization(self.store, normalized)
        self.assertEqual(
            result,
            {
                "normalized_id": normalized,
                "raw_id": raw,
                "replayed_id": normalized,
                "matched": True,
            },
        )
        self.assertEqual(self.artifact_ids(), before)

    def test_replay_detects_different_stored_output(self):
        raw = self.raw([(1, VALID)])
        wrong = self.store.store(
            "normalized",
            raw,
            {
                "normalizer_version": 1,
                "config": self.config.as_dict(),
            },
            [(1, {"other": "valid but not the prescribed transformation"})],
        )
        before = self.artifact_ids()
        result = replay_normalization(self.store, wrong)
        self.assertFalse(result["matched"])
        self.assertNotEqual(result["replayed_id"], wrong)
        self.assertEqual(self.artifact_ids(), before)

    def test_replay_rejects_unknown_engine_version(self):
        raw = self.raw([(1, VALID)])
        child = self.store.store(
            "normalized",
            raw,
            {
                "normalizer_version": 2,
                "config": self.config.as_dict(),
            },
            [],
        )
        with self.assertRaisesRegex(NormalizeError, "unsupported normalizer version"):
            replay_normalization(self.store, child)

    def test_replay_temporary_catalog_is_removed_on_error(self):
        raw = self.raw([(1, VALID)])
        normalized = normalize(self.store, raw, self.config)
        created = []
        tempdir = tempfile.TemporaryDirectory

        def capture(*args, **kwargs):
            directory = tempdir(*args, **kwargs)
            created.append(Path(directory.name))
            return directory

        with (
            patch("signaltrail.normalize.service.tempfile.TemporaryDirectory", capture),
            patch(
                "signaltrail.normalize.service.normalize",
                side_effect=RuntimeError("replay error"),
            ),
            self.assertRaisesRegex(RuntimeError, "replay error"),
        ):
            replay_normalization(self.store, normalized)
        self.assertEqual(len(created), 1)
        self.assertFalse(created[0].exists())

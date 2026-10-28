"""A successful correlation preview must fit the real catalog write limits."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from signaltrail.correlation import correlate, parse_correlation_config
from signaltrail.correlation.report import correlation_preview
from signaltrail.normalize import normalize, parse_config
from signaltrail.quality import parse_quality_config, validate
from signaltrail.storage import InvalidArtifact, Limits, Storage
from signaltrail.storage.encoding import json_bytes

NORMALIZE = {
    "version": 1,
    "timestamp": "/time",
    "severity": "/level",
    "entity": "/host",
    "message": None,
    "severity_map": {"info": "info"},
    "on_error": "fail",
}
QUALITY = {"version": 1, "rules": [{"id": "host", "op": "required", "field": "entity"}]}
CORRELATE = {"version": 1, "window_seconds": 60}
EVENT = {"time": "2026-01-01T00:00:00Z", "level": "info", "host": "api"}


class CorrelationPreviewLimitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Storage(Path(self.temp.name) / "catalog.sqlite")
        self.addCleanup(self.store.close)
        raw = self.store.store_raw(
            ((line, EVENT) for line in range(1, 301)),
            {
                "source_sha256": "a" * 64,
                "source_size": 1,
            },
        )
        normalized = normalize(self.store, raw, parse_config(NORMALIZE))
        self.validated = validate(self.store, normalized, parse_quality_config(QUALITY))
        self.config = parse_correlation_config(CORRELATE)

    def ids(self):
        return {artifact.id for artifact in self.store.list_artifacts()}

    def test_oversized_group_is_rejected_by_preview_and_publication(self):
        self.store.limits = Limits(row_bytes=256)
        before_ids = self.ids()
        before_changes = self.store._connection.total_changes
        tempdir = tempfile.TemporaryDirectory
        paths = []

        def capture(*args, **kwargs):
            directory = tempdir(*args, **kwargs)
            if kwargs.get("prefix") == "signaltrail-correlation-preview-":
                paths.append(Path(directory.name))
            return directory

        with (
            patch(
                "signaltrail.correlation.report.tempfile.TemporaryDirectory", capture
            ),
            self.assertRaisesRegex(InvalidArtifact, "record exceeds storage limit"),
        ):
            correlation_preview(self.store, self.validated, self.config)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())
        self.assertEqual(self.ids(), before_ids)
        self.assertEqual(self.store._connection.total_changes, before_changes)
        with self.assertRaisesRegex(InvalidArtifact, "record exceeds storage limit"):
            correlate(self.store, self.validated, self.config)
        self.assertEqual(self.ids(), before_ids)

    def test_exact_row_byte_boundary_agrees_with_real_write(self):
        correlated = correlate(self.store, self.validated, self.config)
        groups = list(self.store.iterate(correlated))
        self.assertEqual(len(groups), 1)
        required = len(json_bytes(groups[0][1]))
        self.assertGreater(required, 256)
        self.store.limits = Limits(row_bytes=required)
        before_ids = self.ids()
        result = correlation_preview(self.store, self.validated, self.config)
        self.assertEqual(result["output_events"], 300)
        self.assertEqual(self.ids(), before_ids)
        self.assertEqual(correlate(self.store, self.validated, self.config), correlated)
        self.store.limits = Limits(row_bytes=required - 1)
        with self.assertRaisesRegex(InvalidArtifact, "record exceeds storage limit"):
            correlation_preview(self.store, self.validated, self.config)
        with self.assertRaisesRegex(InvalidArtifact, "record exceeds storage limit"):
            correlate(self.store, self.validated, self.config)

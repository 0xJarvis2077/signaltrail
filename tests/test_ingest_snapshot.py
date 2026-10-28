import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from signaltrail.ingest import IngestError, InputLimitError, ParseLimits, open_source


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "events.jsonl"
        self.source.write_bytes(b'{"value":1}\n')

    def test_snapshot_is_stable_and_identifies_original_bytes(self):
        expected = self.source.read_bytes()
        with open_source(self.source, ParseLimits()) as snapshot:
            self.source.write_text("different", encoding="utf-8")
            self.assertEqual(snapshot.path.read_bytes(), expected)
            self.assertEqual(snapshot.size, len(expected))
            self.assertEqual(snapshot.sha256, hashlib.sha256(expected).hexdigest())
            copied = snapshot.path
        self.assertFalse(copied.exists())
        snapshot.close()

    def test_source_limit_includes_exact_boundary(self):
        limits = ParseLimits(max_source_bytes=len(self.source.read_bytes()))
        with open_source(self.source, limits) as snapshot:
            self.assertEqual(snapshot.size, limits.max_source_bytes)
        with self.assertRaises(InputLimitError):
            open_source(
                self.source, ParseLimits(max_source_bytes=limits.max_source_bytes - 1)
            )

    def test_missing_and_directory_rejected(self):
        with self.assertRaises(IngestError):
            open_source(self.source.parent / "missing", ParseLimits())
        with self.assertRaises(IngestError):
            open_source(self.source.parent, ParseLimits())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_named_pipe_is_rejected_without_waiting_for_a_writer(self):
        pipe = self.source.parent / "pipe"
        os.mkfifo(pipe)
        with self.assertRaises(IngestError):
            open_source(pipe, ParseLimits())

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires O_NOFOLLOW")
    def test_symbolic_link_is_rejected(self):
        link = self.source.parent / "link"
        link.symlink_to(self.source)
        with self.assertRaises(IngestError):
            open_source(link, ParseLimits())

    def test_invalid_limits_are_rejected(self):
        for value in (0, -1, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ParseLimits(max_records=value)

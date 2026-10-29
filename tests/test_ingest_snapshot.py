import errno
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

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

    def test_missing_safety_flags_reject_before_opening_source(self):
        for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
            for missing in (None, 0):
                fake_os = Mock(wraps=os)
                fake_os.O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 1)
                fake_os.O_NONBLOCK = getattr(os, "O_NONBLOCK", 1)
                setattr(fake_os, flag, missing)
                with (
                    self.subTest(flag=flag, missing=missing),
                    patch("signaltrail.safeio.os", fake_os),
                    self.assertRaises(IngestError),
                ):
                    open_source(self.source, ParseLimits())
                fake_os.open.assert_not_called()

    @unittest.skipUnless(
        getattr(os, "O_NOFOLLOW", 0) and getattr(os, "O_NONBLOCK", 0),
        "requires safe source-opening flags",
    )
    def test_descriptors_and_staging_are_cleaned_on_open_failures(self):
        for failure in ("fstat", "source_fdopen", "output_fdopen", "sha256"):
            with self.subTest(failure=failure):
                fake_os = Mock(wraps=os)
                snapshot_os = Mock(wraps=os)
                fake_os.O_RDONLY = os.O_RDONLY
                fake_os.O_NOFOLLOW = os.O_NOFOLLOW
                fake_os.O_NONBLOCK = os.O_NONBLOCK
                fake_tempfile = Mock(wraps=tempfile)
                fake_hashlib = Mock(wraps=hashlib)
                descriptors = []
                staging = []

                def capture_open(*args, descriptors=descriptors, **kwargs):
                    descriptor = os.open(*args, **kwargs)
                    descriptors.append(descriptor)
                    return descriptor

                def capture_mkstemp(
                    *, descriptors=descriptors, staging=staging, **kwargs
                ):
                    descriptor, name = tempfile.mkstemp(dir=self.temp.name, **kwargs)
                    descriptors.append(descriptor)
                    staging.append(Path(name))
                    return descriptor, name

                def failing_fdopen(descriptor, mode, failure=failure):
                    if (failure == "source_fdopen" and mode == "rb") or (
                        failure == "output_fdopen" and mode == "wb"
                    ):
                        raise OSError("injected fdopen failure")
                    return os.fdopen(descriptor, mode)

                fake_os.open.side_effect = capture_open
                fake_os.fdopen.side_effect = failing_fdopen
                snapshot_os.fdopen.side_effect = failing_fdopen
                if failure == "fstat":
                    fake_os.fstat.side_effect = OSError("injected fstat failure")
                if failure == "sha256":
                    fake_hashlib.sha256.side_effect = OSError("injected hash failure")
                fake_tempfile.mkstemp.side_effect = capture_mkstemp
                with (
                    patch("signaltrail.ingest.snapshot.os", snapshot_os),
                    patch("signaltrail.safeio.os", fake_os),
                    patch("signaltrail.ingest.snapshot.tempfile", fake_tempfile),
                    patch("signaltrail.ingest.snapshot.hashlib", fake_hashlib),
                    self.assertRaises(
                        OSError
                        if failure in ("output_fdopen", "sha256")
                        else IngestError
                    ),
                ):
                    open_source(self.source, ParseLimits())
                staged_failure = failure in ("output_fdopen", "sha256")
                self.assertEqual(len(descriptors), 2 if staged_failure else 1)
                self.assertEqual(len(staging), 1 if staged_failure else 0)
                for descriptor in descriptors:
                    with self.assertRaises(OSError) as error:
                        os.fstat(descriptor)
                    self.assertEqual(error.exception.errno, errno.EBADF)
                for path in staging:
                    self.assertFalse(path.exists())

    def test_invalid_limits_are_rejected(self):
        for value in (0, -1, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ParseLimits(max_records=value)

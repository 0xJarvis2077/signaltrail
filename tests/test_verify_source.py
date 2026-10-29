"""Verify only the stored source digest and size, without authentication or replay."""

import errno
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from signaltrail.ingest import IngestError, ParseLimits
from signaltrail.ingest.snapshot import open_regular_input
from signaltrail.ingest.source_verify import verify_source
from signaltrail.storage import ArtifactCorrupt, InvalidArtifact, Storage


class VerifySourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "workspace.sqlite"

    def command(self, *args):
        return subprocess.run(
            [
                sys.executable,
                "-S",
                "-m",
                "signaltrail",
                "--db",
                str(self.database),
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def success(self, *args):
        result = self.command(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def fail(self, *args):
        result = self.command(*args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        self.assertTrue(json.loads(result.stderr)["error"])

    def ingest(self, name, content, kind):
        path = self.root / name
        path.write_bytes(content)
        identifier = self.success("ingest", str(path), "--format", kind)["artifact_id"]
        return path, identifier

    def test_jsonl_csv_and_empty_source_match_without_publishing(self):
        for name, content, kind in (
            ("events.jsonl", b'{"name":"a"}\n', "jsonl"),
            ("events.csv", "name\n你好\n".encode(), "csv"),
            ("empty.jsonl", b"", "jsonl"),
        ):
            with self.subTest(kind=kind, size=len(content)):
                path, identifier = self.ingest(name, content, kind)
                before = self.success("list")
                expected = {
                    "artifact_id": identifier,
                    "matched": True,
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "bytes": len(content),
                }
                self.assertEqual(
                    self.success("verify-source", identifier, str(path)), expected
                )
                with Storage(self.database, create=False) as store:
                    self.assertEqual(verify_source(store, identifier, path), expected)
                self.assertEqual(self.success("list"), before)

    def test_wrong_bytes_or_length_are_rejected_without_publishing(self):
        original = b'{"x":1}\n'
        path, identifier = self.ingest("source.jsonl", original, "jsonl")
        before = self.success("list")
        for changed in (b'{"x":2}\n', original + b" "):
            with self.subTest(changed=changed):
                path.write_bytes(changed)
                self.fail("verify-source", identifier, str(path))
                with (
                    Storage(self.database, create=False) as store,
                    self.assertRaises(IngestError),
                ):
                    verify_source(store, identifier, path)
                self.assertEqual(self.success("list"), before)

    def test_matching_digest_is_not_a_parse_replay(self):
        content = b'{"x":1}\n'
        path = self.root / "declared-source.jsonl"
        path.write_bytes(content)
        with Storage(self.database) as store:
            identifier = store.store_raw(
                [(1, {"x": 999})],
                {
                    "source_sha256": hashlib.sha256(content).hexdigest(),
                    "source_size": len(content),
                    "format": "jsonl",
                },
            )
            self.assertTrue(verify_source(store, identifier, path)["matched"])
        self.assertTrue(self.success("verify-source", identifier, str(path))["matched"])
        self.assertEqual(len(self.success("list")["artifacts"]), 1)

    def test_digest_match_does_not_override_wrong_recorded_size(self):
        content = b'{"x":1}\n'
        path = self.root / "source.jsonl"
        path.write_bytes(content)
        with Storage(self.database) as store:
            identifier = store.store_raw(
                [(1, {"x": 1})],
                {
                    "source_sha256": hashlib.sha256(content).hexdigest(),
                    "source_size": len(content) + 1,
                },
            )
            with self.assertRaisesRegex(IngestError, "size"):
                verify_source(store, identifier, path)
            self.assertEqual(len(store.list_artifacts()), 1)
        self.fail("verify-source", identifier, str(path))

    def test_recorded_source_size_above_limit_fails_before_open(self):
        path = self.root / "source.jsonl"
        content = b'{"x":1}\n'
        path.write_bytes(content)
        with Storage(self.database) as store:
            identifier = store.store_raw(
                [(1, {"x": 1})],
                {
                    "source_sha256": hashlib.sha256(content).hexdigest(),
                    "source_size": ParseLimits().max_source_bytes + 1,
                },
            )
            with (
                patch("signaltrail.ingest.source_verify.open_source") as opener,
                self.assertRaisesRegex(IngestError, "max_source_bytes"),
            ):
                verify_source(store, identifier, path)
            opener.assert_not_called()
            self.assertEqual(len(store.list_artifacts()), 1)
        self.fail("verify-source", identifier, str(path))

    def test_missing_source_and_nonraw_artifact_fail_without_writes(self):
        path, identifier = self.ingest("source.jsonl", b'{"x":1}\n', "jsonl")
        with Storage(self.database, create=False) as store:
            child = store.store("normalized", identifier, {}, [(1, {"x": 1})])
        before = self.success("list")
        self.fail("verify-source", identifier, str(self.root / "missing"))
        self.fail("verify-source", child, str(path))
        with Storage(self.database, create=False) as store:
            with self.assertRaises(IngestError):
                verify_source(store, identifier, self.root / "missing")
            with self.assertRaises(InvalidArtifact):
                verify_source(store, child, path)
        self.assertEqual(self.success("list"), before)

    def test_corrupt_artifact_rejected_before_source_comparison(self):
        path, identifier = self.ingest("source.jsonl", b'{"x":1}\n', "jsonl")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE records SET value=? WHERE artifact_id=?",
                ('{"x":2}', identifier),
            )
        self.fail("verify-source", identifier, str(path))
        with Storage(self.database, create=False) as store:
            with self.assertRaises(ArtifactCorrupt):
                verify_source(store, identifier, path)
            self.assertEqual(len(store.list_artifacts()), 1)

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlinks")
    def test_symlink_source_is_rejected(self):
        path, identifier = self.ingest("source.jsonl", b'{"x":1}\n', "jsonl")
        link = self.root / "link"
        link.symlink_to(path)
        self.fail("verify-source", identifier, str(link))
        self.assertEqual(len(self.success("list")["artifacts"]), 1)

    @unittest.skipUnless(
        hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"),
        "requires FIFO and nonblocking file-open support",
    )
    def test_fifo_source_without_writer_is_rejected_promptly(self):
        _, identifier = self.ingest("source.jsonl", b'{"x":1}\n', "jsonl")
        fifo = self.root / "source.fifo"
        try:
            os.mkfifo(fifo)
        except OSError as exc:
            if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EPERM, errno.EACCES):
                self.skipTest(f"FIFO unavailable in test directory: {exc}")
            raise
        self.fail("verify-source", identifier, str(fifo))
        self.assertEqual(len(self.success("list")["artifacts"]), 1)

    def test_snapshot_cleanup_and_path_replacement_after_open(self):
        original = b'{"x":1}\n'
        path, identifier = self.ingest("source.jsonl", original, "jsonl")
        replacement = self.root / "replacement"
        replacement.write_bytes(b'{"x":2}\n')
        snapshots = []
        real_mkstemp = tempfile.mkstemp

        def tracked_mkstemp(**kwargs):
            descriptor, name = real_mkstemp(dir=self.root, **kwargs)
            snapshots.append(Path(name))
            return descriptor, name

        def replace_after_open(source, label):
            stream = open_regular_input(source, label)
            replacement.replace(path)
            return stream

        with (
            Storage(self.database, create=False) as store,
            patch(
                "signaltrail.ingest.snapshot.open_regular_input",
                side_effect=replace_after_open,
            ),
            patch(
                "signaltrail.ingest.snapshot.tempfile.mkstemp",
                side_effect=tracked_mkstemp,
            ),
        ):
            report = verify_source(store, identifier, path)
        self.assertTrue(report["matched"])
        self.assertEqual(report["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(path.read_bytes(), b'{"x":2}\n')
        self.assertEqual(len(snapshots), 1)
        self.assertFalse(snapshots[0].exists())
        self.assertEqual(len(self.success("list")["artifacts"]), 1)


if __name__ == "__main__":
    unittest.main()

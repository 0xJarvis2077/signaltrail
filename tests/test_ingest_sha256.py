"""Pinned intake validates copied bytes before parsing or publication."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from signaltrail.ingest import IngestError, ParseLimits, open_source, parse_source
from signaltrail.ingest.snapshot import open_regular_input
from signaltrail.storage import Storage


class IngestSha256Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "workspace.sqlite"
        self.source = self.root / "events.csv"
        self.source_bytes = "name,message\n001,你好\n".encode()
        self.source.write_bytes(self.source_bytes)
        self.digest = hashlib.sha256(self.source_bytes).hexdigest()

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

    def test_cli_matching_pin_preserves_identity_and_utf8_csv(self):
        ordinary = self.success("ingest", str(self.source), "--format", "csv")
        pinned = self.success(
            "ingest", str(self.source), "--format", "csv", "--sha256", self.digest
        )
        self.assertEqual(pinned["artifact_id"], ordinary["artifact_id"])
        artifact = pinned["artifact_id"]
        events = self.success("events", artifact)["events"]
        self.assertEqual(
            events, [{"line": 2, "value": {"name": "001", "message": "你好"}}]
        )
        self.assertEqual(len(self.success("list")["artifacts"]), 1)

    def test_cli_mismatch_and_malformed_pin_do_not_publish_or_leak_input(self):
        artifact = self.success("ingest", str(self.source), "--format", "csv")[
            "artifact_id"
        ]
        before = self.success("list")
        for pin in ("0" * 64, "private-invalid-pin", "f" * 63, "g" * 64, ""):
            with self.subTest(pin=pin[:16]):
                result = self.command(
                    "ingest", str(self.source), "--format", "csv", "--sha256", pin
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)
                error = json.loads(result.stderr)["error"]
                self.assertTrue(error)
                if pin:
                    self.assertNotIn(pin, error)
                self.assertEqual(self.success("list"), before)
                self.assertTrue(self.success("verify", artifact)["valid"])

    def test_snapshot_pin_survives_original_path_replacement(self):
        limits = ParseLimits()
        with open_source(self.source, limits, expected_sha256=self.digest) as snapshot:
            snapshot_path = snapshot.path
            replacement = self.root / "replacement.csv"
            replacement.write_bytes(b"name,message\n999,changed\n")
            replacement.replace(self.source)
            records = list(parse_source(snapshot, "csv", limits))
            self.assertEqual(snapshot.sha256, self.digest)
            self.assertEqual(
                [record.value for record in records],
                [{"name": "001", "message": "你好"}],
            )
        self.assertFalse(snapshot_path.exists())
        with self.assertRaises(IngestError):
            open_source(self.source, limits, expected_sha256=self.digest)

    def test_path_replaced_after_open_pins_the_open_descriptor(self):
        replacement_bytes = b"name,message\n999,changed\n"
        replacement_digest = hashlib.sha256(replacement_bytes).hexdigest()
        for pin, accepted in ((self.digest, True), (replacement_digest, False)):
            with self.subTest(pin=pin):
                self.source.write_bytes(self.source_bytes)
                replacement = self.root / "replacement.csv"
                replacement.write_bytes(replacement_bytes)

                def replace_after_open(path, label, replacement=replacement):
                    stream = open_regular_input(path, label)
                    replacement.replace(self.source)
                    return stream

                with patch(
                    "signaltrail.ingest.snapshot.open_regular_input",
                    side_effect=replace_after_open,
                ) as opener:
                    if accepted:
                        with open_source(
                            self.source, ParseLimits(), expected_sha256=pin
                        ) as snapshot:
                            self.assertEqual(snapshot.sha256, self.digest)
                            self.assertEqual(
                                snapshot.path.read_bytes(), self.source_bytes
                            )
                    else:
                        with self.assertRaises(IngestError):
                            open_source(self.source, ParseLimits(), expected_sha256=pin)
                    opener.assert_called_once()
                self.assertEqual(self.source.read_bytes(), replacement_bytes)

    def test_modified_pinned_snapshot_cannot_be_published(self):
        limits = ParseLimits()
        with open_source(self.source, limits, expected_sha256=self.digest) as snapshot:
            snapshot_path = snapshot.path
            altered = "name,message\n001,再见\n".encode()
            self.assertEqual(len(altered), snapshot.size)
            snapshot.path.write_bytes(altered)
            with Storage(self.database) as store:
                records = parse_source(snapshot, "csv", limits)
                with self.assertRaises(IngestError):
                    store.store_raw(
                        ((record.line, record.value) for record in records),
                        {
                            "source_sha256": snapshot.sha256,
                            "source_size": snapshot.size,
                        },
                    )
                self.assertEqual(store.list_artifacts(), [])
        self.assertFalse(snapshot_path.exists())

    def test_api_malformed_pin_fails_before_open_without_disclosure(self):
        for pin in ("private-pin", "A" * 64, "f" * 63, 123):
            with (
                self.subTest(pin=pin),
                patch("signaltrail.ingest.snapshot.open_regular_input") as opener,
                self.assertRaises(IngestError) as caught,
            ):
                open_source(self.source, ParseLimits(), expected_sha256=pin)
            opener.assert_not_called()
            self.assertNotIn(str(pin), str(caught.exception))

    def test_mismatched_snapshot_is_removed(self):
        real_mkstemp = tempfile.mkstemp
        names = []

        def tracked_mkstemp(**kwargs):
            descriptor, name = real_mkstemp(dir=self.root, **kwargs)
            names.append(Path(name))
            return descriptor, name

        with (
            patch(
                "signaltrail.ingest.snapshot.tempfile.mkstemp",
                side_effect=tracked_mkstemp,
            ),
            self.assertRaises(IngestError),
        ):
            open_source(self.source, ParseLimits(), expected_sha256="0" * 64)
        self.assertEqual(len(names), 1)
        self.assertFalse(names[0].exists())


if __name__ == "__main__":
    unittest.main()

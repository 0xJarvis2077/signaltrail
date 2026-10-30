import hashlib
import io
import json
import os
import sqlite3
import stat
import struct
import tempfile
import unittest
import warnings
import zipfile
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

from signaltrail.alerts.config import parse_alert_config
from signaltrail.alerts.service import evaluate_alerts
from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.service import correlate
from signaltrail.delivery.bundle import DeliveryError, export_bundle
from signaltrail.delivery.verified import open_verified_bundle
from signaltrail.delivery.verify import verify_bundle, verify_stream
from signaltrail.normalize.config import parse_config
from signaltrail.normalize.service import normalize
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.service import validate
from signaltrail.storage import Storage
from signaltrail.storage.encoding import json_bytes


class DeliveryVerifyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = Storage(self.root / "source.sqlite3")
        self.addCleanup(self.store.close)
        raw = self.store.store_raw(
            [
                (
                    1,
                    {
                        "time": "2026-01-01T00:00:00Z",
                        "level": "error",
                        "host": "private-host",
                        "message": "private-message",
                    },
                )
            ],
            {"source_sha256": "f" * 64, "source_size": 50},
        )
        normal = normalize(
            self.store,
            raw,
            parse_config(
                {
                    "version": 1,
                    "timestamp": "/time",
                    "severity": "/level",
                    "entity": "/host",
                    "message": "/message",
                    "severity_map": {"error": "error"},
                    "on_error": "quarantine",
                }
            ),
        )
        quality = validate(
            self.store,
            normal,
            parse_quality_config(
                {
                    "version": 1,
                    "rules": [{"id": "host", "op": "required", "field": "entity"}],
                }
            ),
        )
        grouped = correlate(
            self.store,
            quality,
            parse_correlation_config({"version": 1, "window_seconds": 60}),
        )
        self.root_id = evaluate_alerts(
            self.store,
            grouped,
            parse_alert_config(
                {
                    "version": 1,
                    "rules": [
                        {
                            "id": "spike",
                            "severity": "error",
                            "min_count": 1,
                            "level": "critical",
                        }
                    ],
                }
            ),
        )
        self.bundle = self.root / "bundle.zip"
        self.exported = export_bundle(self.store, self.root_id, self.bundle)

    def members(self):
        with zipfile.ZipFile(self.bundle) as archive:
            return {name: archive.read(name) for name in archive.namelist()}

    def test_file_verification_fails_closed_without_required_open_flags(self):
        for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
            for value in (None, 0):
                fake_os = Mock(wraps=os)
                setattr(fake_os, flag, value)
                with (
                    self.subTest(flag=flag, value=value),
                    patch("signaltrail.safeio.os", fake_os),
                ):
                    with self.assertRaisesRegex(
                        DeliveryError, "requires O_NOFOLLOW and O_NONBLOCK"
                    ):
                        verify_bundle(self.bundle)
                    with (
                        self.assertRaisesRegex(
                            DeliveryError, "requires O_NOFOLLOW and O_NONBLOCK"
                        ),
                        open_verified_bundle(self.bundle),
                    ):
                        self.fail("unsafe input was exposed")
                    # An already-open trusted stream uses a separate API and
                    # does not claim to securely open the original path.
                    with self.bundle.open("rb") as stream:
                        result = verify_stream(stream, self.exported["sha256"])
                    self.assertTrue(result["verified"])
                fake_os.open.assert_not_called()

    def make_zip(self, entries, compression=zipfile.ZIP_STORED):
        destination = self.root / "variant.zip"
        with (
            warnings.catch_warnings(),
            zipfile.ZipFile(destination, "w", compression=compression) as archive,
        ):
            warnings.simplefilter("ignore", UserWarning)
            for name, content in entries:
                archive.writestr(name, content)
        return destination

    def catalog_variant(self, mutator):
        members = self.members()
        catalog = self.root / "mutated.sqlite3"
        catalog.write_bytes(members["catalog.sqlite3"])
        with closing(sqlite3.connect(catalog, isolation_level=None)) as connection:
            mutator(connection)
        catalog_bytes = catalog.read_bytes()
        manifest = json.loads(members["manifest.json"])
        manifest["catalog_size"] = len(catalog_bytes)
        manifest["catalog_sha256"] = hashlib.sha256(catalog_bytes).hexdigest()
        return self.make_zip(
            [
                ("catalog.sqlite3", catalog_bytes),
                ("report.json", members["report.json"]),
                ("manifest.json", json_bytes(manifest)),
            ]
        )

    def test_complete_roundtrip_and_independent_source_workspace(self):
        before = self.store.list_artifacts()
        self.store.close()
        self.store = Storage(self.root / "another.sqlite3")
        self.addCleanup(self.store.close)
        (self.root / "source.sqlite3").unlink()
        result = verify_bundle(self.bundle, self.exported["sha256"])
        self.assertEqual(
            result,
            {
                "verified": True,
                "root_artifact": self.root_id,
                "sha256": self.exported["sha256"],
                "bytes": self.exported["bytes"],
            },
        )
        self.assertTrue(before)
        self.assertEqual(self.store.list_artifacts(), [])

    def test_external_hash_is_strict_and_optional(self):
        self.assertTrue(verify_bundle(self.bundle)["verified"])
        for expected in ("0" * 64, "bad", "A" * 64, 1):
            with self.subTest(expected=expected), self.assertRaises(DeliveryError):
                verify_bundle(self.bundle, expected)

    def test_bundle_rejects_ambiguous_ancestor_metadata(self):
        def add_duplicate(connection):
            row = connection.execute(
                "SELECT id, metadata FROM artifacts WHERE kind='raw'"
            ).fetchone()
            metadata = row[1]
            ambiguous = '{"source_size":999,' + metadata[1:]
            connection.execute(
                "UPDATE artifacts SET metadata=? WHERE id=?", (ambiguous, row[0])
            )

        variant = self.catalog_variant(add_duplicate)
        with self.assertRaises(DeliveryError):
            verify_bundle(variant)

    def test_snapshot_is_immutable_even_if_source_path_changes(self):
        from signaltrail.delivery import verify as module

        original = module._snapshot

        def replace_after_copy(source, destination):
            result = original(source, destination)
            source.write_bytes(b"replaced after snapshot")
            return result

        with patch(
            "signaltrail.delivery.verify._snapshot", side_effect=replace_after_copy
        ):
            result = verify_bundle(self.bundle, self.exported["sha256"])
        self.assertTrue(result["verified"])
        self.assertEqual(self.bundle.read_bytes(), b"replaced after snapshot")

    def test_seekable_stream_is_verified_without_changing_its_position(self):
        data = self.bundle.read_bytes()
        stream = io.BytesIO(data)
        stream.seek(7)
        result = verify_stream(stream, self.exported["sha256"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["sha256"], self.exported["sha256"])
        self.assertEqual(stream.tell(), 7)
        self.assertFalse(stream.closed)
        with self.bundle.open("rb") as file_stream:
            file_stream.seek(13)
            self.assertTrue(verify_stream(file_stream)["verified"])
            self.assertEqual(file_stream.tell(), 13)

    def test_stream_position_is_restored_on_digest_parse_and_read_failure(self):
        stream = io.BytesIO(self.bundle.read_bytes())
        stream.seek(5)
        with self.assertRaises(DeliveryError):
            verify_stream(stream, "0" * 64)
        self.assertEqual(stream.tell(), 5)
        malformed = io.BytesIO(b"not a zip")
        malformed.seek(3)
        with self.assertRaises(DeliveryError):
            verify_stream(malformed)
        self.assertEqual(malformed.tell(), 3)

        class FailedRead(io.BytesIO):
            def read(self, size=-1):
                raise OSError("read failed")

        failing = FailedRead(b"content")
        failing.seek(4)
        with self.assertRaises(DeliveryError):
            verify_stream(failing)
        self.assertEqual(failing.tell(), 4)
        text = io.StringIO("not binary")
        text.seek(2)
        with self.assertRaises(DeliveryError):
            verify_stream(text)
        self.assertEqual(text.tell(), 2)
        closed = io.BytesIO(b"")
        closed.close()
        with self.assertRaises(DeliveryError):
            verify_stream(closed)

    def test_duplicate_extra_traversal_directory_symlink_and_compression_rejected(self):
        members = self.members()
        good = list(members.items())
        link = zipfile.ZipInfo("catalog.sqlite3")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        variants = [
            (good + [("report.json", b"duplicate")], zipfile.ZIP_STORED),
            (good + [("unexpected", b"extra")], zipfile.ZIP_STORED),
            (
                [("../catalog.sqlite3", members["catalog.sqlite3"]), *good[1:]],
                zipfile.ZIP_STORED,
            ),
            (
                [("/catalog.sqlite3", members["catalog.sqlite3"]), *good[1:]],
                zipfile.ZIP_STORED,
            ),
            ([("catalog.sqlite3/", b""), *good[1:]], zipfile.ZIP_STORED),
            ([(link, b"other"), *good[1:]], zipfile.ZIP_STORED),
            (good, zipfile.ZIP_DEFLATED),
            (
                [("catalog.sqlite3", b"0" * (1024 * 1024)), *good[1:]],
                zipfile.ZIP_DEFLATED,
            ),
        ]
        for entries, compression in variants:
            with (
                self.subTest(entries=str(entries[0][0]), compression=compression),
                self.assertRaises(DeliveryError),
            ):
                verify_bundle(self.make_zip(entries, compression))

    def test_encryption_flags_and_extra_bytes_rejected(self):
        original = self.bundle.read_bytes()
        for data in (b"prefix" + original, original + b"tail", original[:-1]):
            self.bundle.write_bytes(data)
            with self.assertRaises(DeliveryError):
                verify_bundle(self.bundle)
        encrypted = bytearray(original)
        central = encrypted.index(b"PK\x01\x02")
        struct.pack_into(
            "<H", encrypted, 6, struct.unpack_from("<H", encrypted, 6)[0] | 1
        )
        struct.pack_into(
            "<H",
            encrypted,
            central + 8,
            struct.unpack_from("<H", encrypted, central + 8)[0] | 1,
        )
        self.bundle.write_bytes(encrypted)
        with self.assertRaises(DeliveryError):
            verify_bundle(self.bundle)
        # A gap before the central directory, with a corrected EOCD offset,
        # is still extra data rather than part of any member.
        central = original.index(b"PK\x01\x02")
        gap = bytearray(original[:central] + b"X" + original[central:])
        struct.pack_into("<I", gap, len(gap) - 22 + 16, central + 1)
        self.bundle.write_bytes(gap)
        with self.assertRaises(DeliveryError):
            verify_bundle(self.bundle)

    def test_crc_tampering_limits_and_invalid_manifest_are_rejected(self):
        original = bytearray(self.bundle.read_bytes())
        with zipfile.ZipFile(io.BytesIO(original)) as archive:
            info = archive.getinfo("catalog.sqlite3")
            offset = (
                info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)
            )
        original[offset] ^= 1
        self.bundle.write_bytes(original)
        with self.assertRaises(DeliveryError):
            verify_bundle(self.bundle)
        self.bundle.unlink()
        export_bundle(self.store, self.root_id, self.bundle)
        with (
            patch(
                "signaltrail.delivery.verify.MAX_BUNDLE_BYTES",
                self.bundle.stat().st_size - 1,
            ),
            self.assertRaises(DeliveryError),
        ):
            verify_bundle(self.bundle)
        members = self.members()
        for invalid in (
            b'{"version":1,"version":1}',
            b'{"version":NaN}',
            b"\xff",
            b"[]",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(DeliveryError):
                verify_bundle(
                    self.make_zip(
                        [
                            (name, invalid if name == "manifest.json" else data)
                            for name, data in members.items()
                        ]
                    )
                )

    def test_member_hash_report_canonicality_and_manifest_validation(self):
        members = self.members()
        manifest = json.loads(members["manifest.json"])
        for altered in (
            {**manifest, "report_size": True},
            {**manifest, "catalog_sha256": "0" * 64},
            {**manifest, "unknown": 1},
        ):
            entries = [
                (name, json_bytes(altered) if name == "manifest.json" else data)
                for name, data in members.items()
            ]
            with self.subTest(altered=altered), self.assertRaises(DeliveryError):
                verify_bundle(self.make_zip(entries))
        noncanonical = json.dumps(json.loads(members["report.json"]), indent=2).encode()
        manifest["report_size"] = len(noncanonical)
        manifest["report_sha256"] = hashlib.sha256(noncanonical).hexdigest()
        entries = [
            (
                name,
                noncanonical
                if name == "report.json"
                else json_bytes(manifest)
                if name == "manifest.json"
                else data,
            )
            for name, data in members.items()
        ]
        with self.assertRaises(DeliveryError):
            verify_bundle(self.make_zip(entries))

    def test_hash_consistent_but_semantically_forged_alert_is_rejected(self):
        members = self.members()
        catalog = self.root / "forged.sqlite3"
        catalog.write_bytes(members["catalog.sqlite3"])
        with Storage(catalog) as scratch:
            header = scratch.get(self.root_id, "alerted")
            rows = deepcopy(list(scratch.iterate(self.root_id, "alerted")))
            rows[0][1]["alerts"][0]["observed"] = 999
            forged = scratch.store("alerted", header.parent_id, header.metadata, rows)
            scratch.verify(forged, "alerted")
            scratch._connection.execute(
                "DELETE FROM records WHERE artifact_id=?", (self.root_id,)
            )
            scratch._connection.execute(
                "DELETE FROM artifacts WHERE id=?", (self.root_id,)
            )
        report = json.loads(members["report.json"])
        report["root_artifact"] = forged
        report["lineage"][-1]["id"] = forged
        report["alerts"]["alerted_id"] = forged
        report_bytes = json_bytes(report)
        catalog_bytes = catalog.read_bytes()
        manifest = json.loads(members["manifest.json"])
        manifest.update(
            {
                "root_artifact": forged,
                "catalog_sha256": hashlib.sha256(catalog_bytes).hexdigest(),
                "catalog_size": len(catalog_bytes),
                "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
                "report_size": len(report_bytes),
            }
        )
        entries = [
            ("catalog.sqlite3", catalog_bytes),
            ("report.json", report_bytes),
            ("manifest.json", json_bytes(manifest)),
        ]
        with self.assertRaises(DeliveryError):
            verify_bundle(self.make_zip(entries))

    def test_validly_hashed_but_incorrect_report_is_rejected_by_replay(self):
        members = self.members()
        report = json.loads(members["report.json"])
        report["lineage"][0]["metadata"]["source_size"] += 1
        report_bytes = json_bytes(report)
        manifest = json.loads(members["manifest.json"])
        manifest["report_sha256"] = hashlib.sha256(report_bytes).hexdigest()
        manifest["report_size"] = len(report_bytes)
        candidate = self.make_zip(
            [
                ("catalog.sqlite3", members["catalog.sqlite3"]),
                ("report.json", report_bytes),
                ("manifest.json", json_bytes(manifest)),
            ]
        )
        with self.assertRaisesRegex(DeliveryError, "semantic replay"):
            verify_bundle(candidate)

    def test_invalid_sqlite_schema_versions_sizes_and_references_are_rejected(self):
        def add_orphan(connection):
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(
                "INSERT INTO records VALUES (?, 0, 1, '{}')", ("0" * 64,)
            )

        def add_artifact(connection):
            connection.execute(
                "INSERT INTO artifacts VALUES (?, 'raw', NULL, '{}', 0, 0)", ("0" * 64,)
            )

        variants = [
            lambda connection: connection.execute("PRAGMA user_version=2"),
            lambda connection: connection.execute("CREATE TABLE unexpected (x)"),
            lambda connection: connection.execute(
                "UPDATE artifacts SET metadata=? WHERE id=?",
                ("x" * 65_537, self.root_id),
            ),
            lambda connection: connection.execute(
                "UPDATE records SET value=? WHERE artifact_id=?",
                ("x" * (1024 * 1024 + 1), self.root_id),
            ),
            add_orphan,
            add_artifact,
        ]
        for operation in variants:
            with (
                self.subTest(operation=repr(operation)),
                self.assertRaises(DeliveryError),
            ):
                verify_bundle(self.catalog_variant(operation))

    def test_corrupt_artifact_error_is_wrapped_but_program_errors_are_not(self):
        def alter_record(connection):
            connection.execute(
                "UPDATE records SET value='{}' WHERE artifact_id=?", (self.root_id,)
            )

        with self.assertRaises(DeliveryError) as captured:
            verify_bundle(self.catalog_variant(alter_record))
        from signaltrail.storage import ArtifactCorrupt

        self.assertIsInstance(captured.exception.__cause__, ArtifactCorrupt)
        for error in (RuntimeError("program bug"), ValueError("program bug")):
            with (
                self.subTest(error=error),
                patch("signaltrail.delivery.verify.make_report", side_effect=error),
                self.assertRaises(type(error)) as caught,
            ):
                verify_bundle(self.bundle)
            self.assertIs(caught.exception, error)

    def test_rebuilt_records_table_without_foreign_key_is_rejected(self):
        # foreign_key_check cannot detect orphan rows when the foreign key is
        # absent. Check both the schema change alone and with hidden records.
        for add_orphan in (False, True):

            def rebuild(connection, include_orphan=add_orphan):
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("ALTER TABLE records RENAME TO old_records")
                connection.execute(
                    "CREATE TABLE records (artifact_id TEXT NOT NULL, "
                    "position INTEGER NOT NULL CHECK (position >= 0), "
                    "source_line INTEGER NOT NULL CHECK (source_line > 0), "
                    "value TEXT NOT NULL, PRIMARY KEY (artifact_id, position), "
                    "UNIQUE (artifact_id, source_line))"
                )
                connection.execute("INSERT INTO records SELECT * FROM old_records")
                connection.execute("DROP TABLE old_records")
                if include_orphan:
                    connection.execute(
                        "INSERT INTO records VALUES (?, 0, 1, ?)",
                        ("0" * 64, '{"hidden":"unrelated"}'),
                    )
                self.assertIsNone(
                    connection.execute("PRAGMA foreign_key_check").fetchone()
                )

            with (
                self.subTest(add_orphan=add_orphan),
                self.assertRaisesRegex(DeliveryError, "schema"),
            ):
                verify_bundle(self.catalog_variant(rebuild))

    def test_rebuilt_records_table_without_checks_or_unique_constraint_is_rejected(
        self,
    ):
        def rebuild(connection):
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("ALTER TABLE records RENAME TO old_records")
            connection.execute(
                "CREATE TABLE records (artifact_id TEXT NOT NULL REFERENCES artifacts(id), "
                "position INTEGER NOT NULL, source_line INTEGER NOT NULL, "
                "value TEXT NOT NULL, PRIMARY KEY (artifact_id, position))"
            )
            connection.execute("INSERT INTO records SELECT * FROM old_records")
            connection.execute("DROP TABLE old_records")
            self.assertIsNone(connection.execute("PRAGMA foreign_key_check").fetchone())

        with self.assertRaisesRegex(DeliveryError, "schema"):
            verify_bundle(self.catalog_variant(rebuild))

    def test_local_header_must_match_directory(self):
        original = bytearray(self.bundle.read_bytes())
        size = struct.unpack_from("<I", original, 18)[0]
        struct.pack_into("<I", original, 18, size + 1)
        self.bundle.write_bytes(original)
        with self.assertRaises(DeliveryError):
            verify_bundle(self.bundle)

    def test_temporary_files_removed_on_failure(self):
        from signaltrail.delivery import verify as module

        original = tempfile.TemporaryDirectory

        def tempdir(*args, **kwargs):
            return original(*args, dir=self.root, **kwargs)

        with (
            patch.object(module.tempfile, "TemporaryDirectory", side_effect=tempdir),
            self.assertRaises(DeliveryError),
        ):
            verify_bundle(self.bundle, "0" * 64)
        self.assertEqual(list(self.root.glob("signaltrail-verify-*")), [])

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires O_NOFOLLOW")
    def test_symlink_source_is_rejected(self):
        link = self.root / "link.zip"
        link.symlink_to(self.bundle)
        with self.assertRaises(DeliveryError):
            verify_bundle(link)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_pipe_source_is_rejected_without_waiting(self):
        pipe = self.root / "input-pipe"
        os.mkfifo(pipe)
        with self.assertRaises(DeliveryError):
            verify_bundle(pipe)

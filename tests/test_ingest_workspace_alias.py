"""Ordinary workspace aliases are rejected before workspace access."""

import errno
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

from signaltrail import cli
from signaltrail.storage import Storage, StorageError


@unittest.skipUnless(
    getattr(os, "O_NOFOLLOW", 0) and getattr(os, "O_NONBLOCK", 0),
    "ingest requires safe file-open flags",
)
class IngestWorkspaceAliasTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = os.environ.copy()
        project = str(Path(__file__).resolve().parent.parent)
        self.env["PYTHONPATH"] = os.pathsep.join(
            value for value in (project, self.env.get("PYTHONPATH", "")) if value
        )

    def invoke(self, database, *arguments):
        args = [
            sys.executable,
            "-S",
            "-m",
            "signaltrail",
            "--db",
            str(database),
            *arguments,
        ]
        return subprocess.run(
            args,
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def command(self, database, source, pin=None):
        args = ["ingest", str(source), "--format", "jsonl"]
        if pin is not None:
            args.extend(("--sha256", pin))
        return self.invoke(database, *args)

    def pins(self, content):
        return (None, hashlib.sha256(content).hexdigest(), "invalid-sha256")

    def file_uris(self, source):
        return (
            "file:" + str(source),
            "file:" + quote(source.name, safe=""),
            source.as_uri(),
            source.as_uri() + "?mode=rwc",
            source.as_uri() + "?mode=ro",
            "file:unrelated.sqlite?mode=rwc",
            "file::memory:",
            "file::memory:?cache=shared",
        )

    def assert_rejected(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        self.assertTrue(json.loads(result.stderr)["error"])

    def assert_workspace_conflict(self, result):
        self.assert_rejected(result)
        error = json.loads(result.stderr)["error"].lower()
        self.assertIn("workspace", error)
        self.assertIn("sidecar", error)

    def workspace_arguments(self, sidecar, safe_config):
        identifier = "a" * 64
        cases = [
            ("verify-source", identifier, str(sidecar)),
            ("export-bundle", identifier, str(sidecar)),
        ]
        for command in (
            "normalize",
            "normalize-preview",
            "validate",
            "quality-preview",
            "correlate",
            "correlation-preview",
            "alert",
            "alert-preview",
        ):
            cases.append((command, identifier, "--config", str(sidecar)))
        for command in (
            "normalize-compare",
            "quality-compare",
            "correlation-compare",
            "alert-compare",
        ):
            cases.extend(
                (
                    (
                        command,
                        identifier,
                        "--left",
                        str(sidecar),
                        "--right",
                        str(safe_config),
                    ),
                    (
                        command,
                        identifier,
                        "--left",
                        str(safe_config),
                        "--right",
                        str(sidecar),
                    ),
                )
            )
        return cases

    def link(self, source, target, *, symbolic):
        try:
            if symbolic:
                target.symlink_to(source)
            else:
                os.link(source, target)
        except OSError as exc:
            if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EPERM, errno.EACCES):
                self.skipTest(f"link unavailable in test directory: {exc}")
            raise

    def test_empty_source_aliases_are_never_overwritten(self):
        for mode in ("same", "normalized", "hardlink", "symlink"):
            for index, pin in enumerate(self.pins(b"")):
                with self.subTest(mode=mode, pin=index):
                    directory = self.root / f"{mode}-{index}"
                    directory.mkdir()
                    source = directory / "events.jsonl"
                    source.write_bytes(b"")
                    if mode == "same":
                        database = source
                    elif mode == "normalized":
                        (directory / "subdir").mkdir()
                        database = directory / "subdir" / ".." / source.name
                    else:
                        database = directory / "workspace.sqlite3"
                        self.link(source, database, symbolic=mode == "symlink")
                    result = self.command(database, source, pin)
                    self.assert_rejected(result)
                    self.assertTrue(source.is_file())
                    self.assertEqual(source.read_bytes(), b"")

    def test_source_sidecars_are_not_changed_for_new_or_existing_workspaces(self):
        content = b'{"message":"source data"}\n'
        for existing in (False, True):
            for symbolic in (False, True):
                for suffix in ("-journal", "-wal", "-shm"):
                    for index, pin in enumerate(self.pins(content)):
                        with self.subTest(
                            existing=existing,
                            symbolic=symbolic,
                            suffix=suffix,
                            pin=index,
                        ):
                            directory = self.root / (
                                f"{existing}-{symbolic}-{suffix[1:]}-{index}"
                            )
                            directory.mkdir()
                            actual = directory / "workspace.sqlite3"
                            if existing:
                                seed = directory / "seed.jsonl"
                                seed.write_bytes(b"{}\n")
                                created = self.command(actual, seed)
                                self.assertEqual(created.returncode, 0, created.stderr)
                                before_database = actual.read_bytes()
                            if symbolic:
                                database = directory / "workspace-link.sqlite3"
                                self.link(actual, database, symbolic=True)
                            else:
                                database = actual
                            source = directory / (actual.name + suffix)
                            source.write_bytes(content)
                            result = self.command(database, source, pin)
                            self.assert_rejected(result)
                            self.assertTrue(source.is_file())
                            self.assertEqual(source.read_bytes(), content)
                            if existing:
                                self.assertEqual(actual.read_bytes(), before_database)
                            else:
                                self.assertFalse(actual.exists())

    def test_hardlinks_to_existing_workspace_sidecars_are_also_protected(self):
        content = b'{"message":"source data"}\n'
        for symbolic in (False, True):
            for suffix in ("-journal", "-wal", "-shm"):
                with self.subTest(symbolic=symbolic, suffix=suffix):
                    directory = self.root / f"hardlink-{symbolic}-{suffix[1:]}"
                    directory.mkdir()
                    actual = directory / "workspace.sqlite3"
                    seed = directory / "seed.jsonl"
                    seed.write_bytes(b"{}\n")
                    created = self.command(actual, seed)
                    self.assertEqual(created.returncode, 0, created.stderr)
                    before_database = actual.read_bytes()
                    source = directory / "evidence.jsonl"
                    source.write_bytes(content)
                    sidecar = directory / (actual.name + suffix)
                    self.link(source, sidecar, symbolic=False)
                    if symbolic:
                        database = directory / "workspace-link.sqlite3"
                        self.link(actual, database, symbolic=True)
                    else:
                        database = actual
                    result = self.command(
                        database, source, hashlib.sha256(content).hexdigest()
                    )
                    self.assert_rejected(result)
                    self.assertEqual(source.read_bytes(), content)
                    self.assertEqual(sidecar.read_bytes(), content)
                    self.assertEqual(actual.read_bytes(), before_database)

    def test_distinct_source_and_existing_workspace_remain_supported(self):
        database = self.root / "workspace.sqlite3"
        source = self.root / "events.jsonl"
        content = b'{"message":"first"}\n'
        source.write_bytes(content)
        first = self.command(database, source)
        self.assertEqual(first.returncode, 0, first.stderr)
        first_id = json.loads(first.stdout)["artifact_id"]
        second = self.command(database, source, hashlib.sha256(content).hexdigest())
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(json.loads(second.stdout)["artifact_id"], first_id)
        self.assertEqual(source.read_bytes(), content)

    def test_sqlite_memory_database_does_not_alias_real_source_filename(self):
        source = self.root / ":memory:"
        source.write_bytes(b"")
        result = self.command(":memory:", ":memory:")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["record_count"], 0)
        self.assertEqual(source.read_bytes(), b"")

    def test_explicit_relative_memory_name_is_a_persistent_database(self):
        source = self.root / "source.jsonl"
        source.write_bytes(b"{}\n")
        database_file = self.root / ":memory:"
        self.assertFalse(database_file.exists())
        for database in ("./:memory:", "././:memory:"):
            with self.subTest(database=database):
                result = self.command(database, source)
                self.assertEqual(result.returncode, 0, result.stderr)
                identifier = json.loads(result.stdout)["artifact_id"]
                self.assertTrue(database_file.is_file())
                self.assertTrue(
                    database_file.read_bytes().startswith(b"SQLite format 3\x00")
                )
                listing = self.invoke(database, "list")
                self.assertEqual(listing.returncode, 0, listing.stderr)
                self.assertIn(
                    identifier,
                    [
                        artifact["id"]
                        for artifact in json.loads(listing.stdout)["artifacts"]
                    ],
                )
                self.assertEqual(source.read_bytes(), b"{}\n")

    def test_exact_memory_read_does_not_open_same_named_disk_workspace(self):
        source = self.root / "seed.jsonl"
        source.write_bytes(b"{}\n")
        result = self.command("./:memory:", source)
        self.assertEqual(result.returncode, 0, result.stderr)
        identifier = json.loads(result.stdout)["artifact_id"]
        database_file = self.root / ":memory:"
        before_database = database_file.read_bytes()
        sidecar = self.root / ":memory:-journal"
        sidecar.write_bytes(b"source sidecar must remain intact")

        result = self.invoke(":memory:", "verify-source", identifier, str(sidecar))
        self.assert_rejected(result)
        self.assertIn("memory", json.loads(result.stderr)["error"].lower())
        self.assertEqual(sidecar.read_bytes(), b"source sidecar must remain intact")
        self.assertEqual(database_file.read_bytes(), before_database)

        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("signaltrail.cli.Storage") as storage,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = cli.main(
                ["--db", ":memory:", "verify-source", identifier, str(sidecar)]
            )
        self.assertNotEqual(status, 0)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("memory", json.loads(stderr.getvalue())["error"].lower())
        storage.assert_not_called()
        self.assertEqual(sidecar.read_bytes(), b"source sidecar must remain intact")
        self.assertEqual(database_file.read_bytes(), before_database)

    def test_storage_api_cannot_reopen_exact_memory_as_a_disk_file(self):
        source = self.root / "seed.jsonl"
        source.write_bytes(b"{}\n")
        result = self.command("./:memory:", source)
        self.assertEqual(result.returncode, 0, result.stderr)
        database_file = self.root / ":memory:"
        before_database = database_file.read_bytes()
        with (
            chdir(self.root),
            patch("signaltrail.storage.catalog.sqlite3.connect") as connect,
            self.assertRaises(StorageError),
        ):
            Storage(":memory:", create=False)
        connect.assert_not_called()
        self.assertEqual(database_file.read_bytes(), before_database)

    def test_storage_api_relative_special_names_persist_as_disk_files(self):
        metadata = {"source_sha256": "a" * 64, "source_size": 0}
        for path, filename in (
            ("./:memory:", ":memory:"),
            ("./file:normal?mode=memory", "file:normal?mode=memory"),
        ):
            with self.subTest(path=path), chdir(self.root):
                with Storage(path) as store:
                    identifier = store.store_raw([(1, {"value": "saved"})], metadata)
                database_file = self.root / filename
                self.assertTrue(database_file.is_file())
                self.assertTrue(
                    database_file.read_bytes().startswith(b"SQLite format 3\x00")
                )
                with Storage(path, create=False) as reopened:
                    self.assertEqual(reopened.verify(identifier).record_count, 1)
                    self.assertEqual(
                        list(reopened.iterate(identifier)), [(1, {"value": "saved"})]
                    )

    def test_sqlite_file_uris_are_rejected_without_filesystem_mutation(self):
        source = self.root / "source #?.jsonl"
        source.write_bytes(b"")
        original_paths = {path.relative_to(self.root) for path in self.root.rglob("*")}
        for database in self.file_uris(source):
            with self.subTest(database=database):
                result = self.command(database, source)
                self.assert_rejected(result)
                self.assertEqual(source.read_bytes(), b"")
                self.assertEqual(
                    {path.relative_to(self.root) for path in self.root.rglob("*")},
                    original_paths,
                )

    def test_file_uri_rejection_precedes_all_workspace_connections(self):
        source = self.root / "source.jsonl"
        source.write_bytes(b"{}\n")
        for database in self.file_uris(source):
            for arguments in (
                ("list",),
                ("ingest", str(source), "--format", "jsonl"),
                ("verify-source", "a" * 64, str(source)),
            ):
                with self.subTest(database=database, command=arguments[0]):
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with (
                        patch("signaltrail.cli.Storage") as storage,
                        redirect_stdout(stdout),
                        redirect_stderr(stderr),
                    ):
                        status = cli.main(["--db", database, *arguments])
                    self.assertNotEqual(status, 0)
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertTrue(json.loads(stderr.getvalue())["error"])
                    storage.assert_not_called()
                    self.assertEqual(source.read_bytes(), b"{}\n")

    def test_file_colon_in_ordinary_absolute_path_remains_supported(self):
        source = self.root / "source.jsonl"
        source.write_bytes(b"{}\n")
        for database, expected in (
            (
                self.root / "file:workspace.sqlite3",
                self.root / "file:workspace.sqlite3",
            ),
            ("./file:relative.sqlite3", self.root / "file:relative.sqlite3"),
        ):
            with self.subTest(database=database):
                result = self.command(database, source)
                self.assertEqual(result.returncode, 0, result.stderr)
                imported = json.loads(result.stdout)
                self.assertEqual(imported["record_count"], 1)
                self.assertTrue(expected.is_file())
                listing = self.invoke(database, "list")
                self.assertEqual(listing.returncode, 0, listing.stderr)
                self.assertIn(
                    imported["artifact_id"],
                    [
                        artifact["id"]
                        for artifact in json.loads(listing.stdout)["artifacts"]
                    ],
                )
                self.assertEqual(source.read_bytes(), b"{}\n")
        self.assertFalse((self.root / "relative.sqlite3").exists())

    def test_relative_file_colon_path_cannot_overwrite_the_source(self):
        source = self.root / "file:source.jsonl"
        source.write_bytes(b"")
        for database in ("./file:source.jsonl", "././file:source.jsonl"):
            with self.subTest(database=database):
                result = self.command(database, source)
                self.assert_rejected(result)
                self.assertEqual(source.read_bytes(), b"")
                self.assertFalse((self.root / "source.jsonl").exists())

    def test_other_workspace_commands_reject_sidecar_inputs_and_outputs(self):
        content = b"sidecar data must remain intact\n"
        for symbolic in (False, True):
            for suffix in ("-journal", "-wal", "-shm"):
                with self.subTest(symbolic=symbolic, suffix=suffix):
                    directory = self.root / f"other-{symbolic}-{suffix[1:]}"
                    directory.mkdir()
                    actual = directory / "workspace.sqlite3"
                    seed = directory / "seed.jsonl"
                    seed.write_bytes(b"{}\n")
                    created = self.command(actual, seed)
                    self.assertEqual(created.returncode, 0, created.stderr)
                    original_database = actual.read_bytes()
                    database = actual
                    if symbolic:
                        database = directory / "link.sqlite3"
                        self.link(actual, database, symbolic=True)
                    sidecar = directory / (actual.name + suffix)
                    safe_config = directory / "safe.json"
                    safe_config.write_text("{}", encoding="utf-8")
                    for arguments in self.workspace_arguments(sidecar, safe_config):
                        with self.subTest(arguments=arguments):
                            sidecar.write_bytes(content)
                            result = self.invoke(database, *arguments)
                            self.assert_workspace_conflict(result)
                            self.assertTrue(sidecar.is_file())
                            self.assertEqual(sidecar.read_bytes(), content)
                            self.assertEqual(actual.read_bytes(), original_database)

    def test_sidecar_conflicts_are_rejected_before_opening_database(self):
        database = self.root / "workspace.sqlite3"
        sidecar = self.root / "workspace.sqlite3-journal"
        safe_config = self.root / "safe.json"
        sidecar.write_bytes(b"keep sidecar")
        safe_config.write_text("{}", encoding="utf-8")
        for arguments in self.workspace_arguments(sidecar, safe_config):
            with self.subTest(arguments=arguments):
                stdout, stderr = io.StringIO(), io.StringIO()
                with (
                    patch("signaltrail.cli.Storage") as storage,
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    status = cli.main(["--db", str(database), *arguments])
                self.assertNotEqual(status, 0)
                self.assertEqual(stdout.getvalue(), "")
                error = json.loads(stderr.getvalue())["error"].lower()
                self.assertIn("workspace", error)
                self.assertIn("sidecar", error)
                storage.assert_not_called()
                self.assertEqual(sidecar.read_bytes(), b"keep sidecar")
                self.assertFalse(database.exists())

    def test_bundle_commands_ignore_unrelated_workspace_path(self):
        bundle = self.root / "independent.zip"
        receipt = self.root / "receipt.json"
        bundle.write_bytes(b"not a bundle")
        receipt.write_bytes(b"{}")
        cases = (
            ("verify-bundle", str(bundle)),
            ("compare-bundles", str(bundle), str(bundle)),
            ("verify-comparison", str(bundle), str(bundle), str(receipt)),
            ("compare-series", str(bundle), str(bundle)),
            ("verify-series", str(receipt), str(bundle), str(bundle)),
        )
        for database in (
            bundle,
            ":memory:",
            "file::memory:?cache=shared",
            bundle.as_uri(),
        ):
            for args in cases:
                with self.subTest(command=args[0], database=database):
                    result = self.invoke(database, *args)
                    self.assert_rejected(result)
                    self.assertNotIn(
                        "workspace", json.loads(result.stderr)["error"].lower()
                    )
                    self.assertEqual(bundle.read_bytes(), b"not a bundle")


if __name__ == "__main__":
    unittest.main()

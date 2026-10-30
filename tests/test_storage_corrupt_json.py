"""Corrupt stored JSON fails as an artifact error through API and CLI."""

import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from signaltrail import cli
from signaltrail.storage import ArtifactCorrupt, Storage


class CorruptJsonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "store.sqlite"
        self.store = Storage(self.database)
        self.addCleanup(self.store.close)
        self.metadata = {"source_sha256": "c" * 64, "source_size": 1}
        self.identity = self.store.store_raw([(1, {"value": "ok"})], self.metadata)

    def mutate(self, table, column, value):
        # The table and column names are fixed by the test, not caller input.
        key = "id" if table == "artifacts" else "artifact_id"
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                f"UPDATE {table} SET {column}=? WHERE {key}=?",
                (value, self.identity),
            )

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

    def assert_cli_corrupt(self, *args):
        result = self.command(*args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        error = json.loads(result.stderr)["error"].lower()
        self.assertTrue(
            any(word in error for word in ("corrupt", "invalid", "integrity"))
        )

    def invalid_objects(self):
        values = [
            '{"x":NaN}',
            '{"x":Infinity}',
            '{"x":-Infinity}',
            '{"x":1e999}',
            '{"x":"\\ud800"}',
        ]
        # Include an over-deep document when this Python's JSON decoder
        # actually hits its recursion guard; implementations may differ.
        depth = sys.getrecursionlimit() * 3
        deep = '{"x":' + "[" * depth + "0" + "]" * depth + "}"
        try:
            json.loads(deep)
        except RecursionError:
            values.append(deep)
        return values

    def test_valid_artifact_remains_readable(self):
        self.assertEqual(self.store.get(self.identity).metadata, self.metadata)
        self.assertEqual(
            [item.id for item in self.store.list_artifacts()], [self.identity]
        )
        self.assertEqual(
            list(self.store.iterate(self.identity)), [(1, {"value": "ok"})]
        )
        self.assertEqual(self.store.verify(self.identity).id, self.identity)
        for args in (
            ("inspect", self.identity),
            ("list",),
            ("verify", self.identity),
            ("events", self.identity),
        ):
            with self.subTest(command=args[0]):
                result = self.command(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIsInstance(json.loads(result.stdout), dict)

    def test_corrupt_metadata_rejected_by_all_read_paths(self):
        for value in self.invalid_objects():
            with self.subTest(value=value[:40]):
                self.mutate("artifacts", "metadata", value)
                for operation in (
                    lambda: self.store.get(self.identity),
                    self.store.list_artifacts,
                    lambda: list(self.store.iterate(self.identity)),
                    lambda: self.store.verify(self.identity),
                ):
                    with self.assertRaises(ArtifactCorrupt):
                        operation()
                for args in (
                    ("inspect", self.identity),
                    ("list",),
                    ("verify", self.identity),
                    ("events", self.identity),
                ):
                    self.assert_cli_corrupt(*args)

    def test_ambiguous_metadata_rejected_even_if_last_values_match(self):
        child = self.store.store("normalized", self.identity, {}, [(1, {})])
        digest = "c" * 64
        examples = (
            f'{{"source_sha256":"{digest}","source_size":99,"source_size":1}}',
            f'{{"source_sha256":"{digest}","source_size":1,"source_size":1}}',
            f'{{"source_sha256":"{digest}","source_size":1,"\\u0073ource_size":1}}',
        )
        for value in examples:
            for data in (value, value.encode("utf-8")):
                with self.subTest(value=value, storage_type=type(data).__name__):
                    self.mutate("artifacts", "metadata", data)
                    for operation in (
                        lambda: self.store.get(self.identity),
                        lambda: self.store.verify(self.identity),
                        lambda: self.store.verify(child),
                    ):
                        with self.assertRaises(ArtifactCorrupt):
                            operation()
                    self.assert_cli_corrupt("verify", child)

    def test_nested_duplicate_metadata_rejected(self):
        metadata = {**self.metadata, "config": {"x": 1}}
        identity = self.store.store_raw([(1, {})], metadata)
        self.identity = identity
        self.mutate(
            "artifacts", "metadata",
            f'{{"source_sha256":"{"c" * 64}","source_size":1,"config":{{"x":2,"x":1}}}}',
        )
        with self.assertRaises(ArtifactCorrupt):
            self.store.verify(identity)

    def test_equivalent_noncanonical_metadata_remains_verifiable(self):
        metadata = f'{{ "source_size" : 1, "source_sha256" : "{"c" * 64}" }}'
        for data in (metadata, metadata.encode("utf-8")):
            with self.subTest(storage_type=type(data).__name__):
                self.mutate("artifacts", "metadata", data)
                self.assertEqual(self.store.verify(self.identity).metadata, self.metadata)

    def test_extremely_deep_metadata_cli_never_prints_a_traceback(self):
        # Python versions differ in whether they can decode and render this
        # depth. If either step fails, the CLI must report it structurally.
        depth = sys.getrecursionlimit() * 3
        deep = '{"x":' + "[" * depth + "0" + "]" * depth + "}"
        self.mutate("artifacts", "metadata", deep)
        for args in (("inspect", self.identity), ("list",)):
            with self.subTest(command=args[0]):
                result = self.command(*args)
                self.assertNotIn("Traceback", result.stderr)
                if result.returncode:
                    self.assertEqual(result.stdout, "")
                    self.assertIn("error", json.loads(result.stderr))
                else:
                    self.assertIsInstance(json.loads(result.stdout), dict)

    def test_supported_deep_metadata_is_readable_through_cli(self):
        depth = 1500
        encoded = "[" * depth + "0" + "]" * depth
        try:
            value = json.loads(encoded)
            json.dumps(value)
        except RecursionError:
            self.skipTest("this Python cannot decode and encode this nesting depth")
        metadata = {**self.metadata, "nested": value}
        identity = self.store.store_raw([(1, {"value": "deep"})], metadata)
        self.assertEqual(self.store.verify(identity).id, identity)
        for args in (("inspect", identity), ("list",)):
            with self.subTest(command=args[0]):
                result = self.command(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIsInstance(json.loads(result.stdout), dict)

    def test_main_returns_structured_error_when_execute_recurses(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("signaltrail.cli.execute", side_effect=RecursionError("injected")),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = cli.main(["list"])
        self.assertNotEqual(status, 0)
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertIn("error", json.loads(stderr.getvalue()))

    def test_main_returns_structured_error_when_result_encoding_recurses(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        real_dumps = json.dumps

        def fail_output_only(*args, **kwargs):
            if kwargs.get("allow_nan") is False:
                raise RecursionError("injected")
            return real_dumps(*args, **kwargs)

        with (
            patch("signaltrail.cli.execute", return_value={"artifacts": []}),
            patch("signaltrail.cli.json.dumps", side_effect=fail_output_only),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = cli.main(["list"])
        self.assertNotEqual(status, 0)
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertIn("error", json.loads(stderr.getvalue()))

    def test_corrupt_records_rejected_by_record_reads_and_verification(self):
        for value in self.invalid_objects():
            with self.subTest(value=value[:40]):
                self.mutate("records", "value", value)
                for operation in (
                    lambda: list(self.store.iterate(self.identity)),
                    lambda: self.store.verify(self.identity),
                ):
                    with self.assertRaises(ArtifactCorrupt):
                        operation()
                for args in (("verify", self.identity), ("events", self.identity)):
                    self.assert_cli_corrupt(*args)


if __name__ == "__main__":
    unittest.main()

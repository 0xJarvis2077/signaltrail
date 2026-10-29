"""Invalid SQLite artifact header fields fail cleanly at every read boundary."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from signaltrail.storage import ArtifactCorrupt, Storage


class CorruptHeaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "catalog.sqlite"
        self.store = Storage(self.database)
        self.addCleanup(self.store.close)
        self.identity = self.store.store_raw(
            [(1, {"value": "ok"})], {"source_sha256": "a" * 64, "source_size": 1}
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

    def assert_corrupt_cli(self, *args):
        result = self.command(*args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("Traceback", result.stderr)
        error = json.loads(result.stderr)["error"]
        self.assertTrue(error)
        return error

    def test_valid_header_still_works(self):
        self.assertEqual(self.store.get(self.identity).id, self.identity)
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

    def test_corrupt_header_fields_are_rejected(self):
        cases = (
            ("kind", sqlite3.Binary(b"raw")),
            ("parent_id", sqlite3.Binary(b"a" * 64)),
            ("record_count", sqlite3.Binary(b"1")),
            ("record_count", 1.5),
            ("record_count", -1),
            ("byte_count", sqlite3.Binary(b"1")),
            ("byte_count", 1.5),
            ("byte_count", -1),
        )
        for column, value in cases:
            with self.subTest(column=column, value=value):
                with closing(sqlite3.connect(self.database)) as connection, connection:
                    # Only fixed test column names are interpolated. Disable CHECK
                    # to represent databases damaged outside normal SQL writes.
                    connection.execute("PRAGMA ignore_check_constraints=ON")
                    previous = connection.execute(
                        f"SELECT {column} FROM artifacts WHERE id=?", (self.identity,)
                    ).fetchone()[0]
                    connection.execute(
                        f"UPDATE artifacts SET {column}=? WHERE id=?",
                        (value, self.identity),
                    )
                try:
                    with self.assertRaises(ArtifactCorrupt):
                        self.store.get(self.identity)
                    if column == "kind":
                        with self.assertRaises(ArtifactCorrupt):
                            self.store.get(self.identity, expected_kind="raw")
                        self.assertIn(
                            "header",
                            self.assert_corrupt_cli("profile", self.identity).lower(),
                        )
                    with self.assertRaises(ArtifactCorrupt):
                        self.store.verify(self.identity)
                    for args in (
                        ("inspect", self.identity),
                        ("list",),
                        ("verify", self.identity),
                        ("events", self.identity),
                    ):
                        self.assert_corrupt_cli(*args)
                finally:
                    with (
                        closing(sqlite3.connect(self.database)) as connection,
                        connection,
                    ):
                        connection.execute(
                            f"UPDATE artifacts SET {column}=? WHERE id=?",
                            (previous, self.identity),
                        )

    def test_header_text_compatibility_and_metadata_blob(self):
        for column, value in (("kind", "UPPER"), ("parent_id", "not-a-sha")):
            with self.subTest(column=column):
                with closing(sqlite3.connect(self.database)) as connection, connection:
                    previous = connection.execute(
                        f"SELECT {column} FROM artifacts WHERE id=?", (self.identity,)
                    ).fetchone()[0]
                    connection.execute(
                        f"UPDATE artifacts SET {column}=? WHERE id=?",
                        (value, self.identity),
                    )
                try:
                    self.assertEqual(
                        getattr(self.store.get(self.identity), column), value
                    )
                    for args in (("inspect", self.identity), ("list",)):
                        result = self.command(*args)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIsInstance(json.loads(result.stdout), dict)
                finally:
                    with (
                        closing(sqlite3.connect(self.database)) as connection,
                        connection,
                    ):
                        connection.execute(
                            f"UPDATE artifacts SET {column}=? WHERE id=?",
                            (previous, self.identity),
                        )
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE artifacts SET metadata=CAST(metadata AS BLOB) WHERE id=?",
                (self.identity,),
            )
        self.assertEqual(self.store.get(self.identity).id, self.identity)
        self.assertEqual(self.store.verify(self.identity).id, self.identity)
        for args in (
            ("inspect", self.identity),
            ("list",),
            ("verify", self.identity),
            ("events", self.identity),
        ):
            result = self.command(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIsInstance(json.loads(result.stdout), dict)


if __name__ == "__main__":
    unittest.main()

"""Closing a CLI output pipe early does not emit interpreter diagnostics."""

import errno
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from signaltrail import cli
from tools.build import build


@unittest.skipUnless(
    getattr(os, "O_NOFOLLOW", 0) and getattr(os, "O_NONBLOCK", 0),
    "fixture ingest requires safe file-open flags",
)
class BrokenPipeCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.database = cls.root / "workspace.sqlite3"
        source = cls.root / "events.jsonl"
        source.write_text(
            (json.dumps({"message": "x" * 1024}) + "\n") * 1000,
            encoding="utf-8",
        )
        result = subprocess.run(
            cls.command("ingest", str(source), "--format", "jsonl"),
            capture_output=True,
            timeout=15,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr.decode("utf-8", errors="replace"))
        cls.artifact_id = json.loads(result.stdout)["artifact_id"]

    @classmethod
    def command(cls, *args, archive=None, unbuffered=False):
        program = [sys.executable, "-S"]
        if unbuffered:
            program.append("-u")
        program.extend([str(archive)] if archive is not None else ["-m", "signaltrail"])
        return [*program, "--db", str(cls.database), *args]

    def assert_closed_pipe(self, *args, archive=None, unbuffered=False):
        process = subprocess.Popen(
            self.command(*args, archive=archive, unbuffered=unbuffered),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertIsNotNone(process.stdout)
        process.stdout.close()
        process.stdout = None
        try:
            _, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            self.fail("CLI did not terminate after its output pipe closed")
        self.assertNotEqual(process.returncode, 0)
        for unwanted in (b"BrokenPipeError", b"Traceback", b"Exception ignored"):
            self.assertNotIn(unwanted, stderr)

    def test_small_and_large_results_handle_closed_pipe(self):
        for args in (("list",), ("events", self.artifact_id)):
            with self.subTest(command=args[0]):
                self.assert_closed_pipe(*args)

    def test_help_version_and_empty_command_handle_closed_pipe(self):
        for args in (("--help",), ("--version",), ()):
            with self.subTest(args=args):
                self.assert_closed_pipe(*args)

    def test_unbuffered_argparse_output_does_not_hide_closed_pipe(self):
        for args in (("--help",), ("--version",), ("inspect", "--help")):
            with self.subTest(args=args):
                self.assert_closed_pipe(*args, unbuffered=True)

    def test_zipapp_handles_closed_pipe(self):
        archive = build(self.root / "signaltrail.pyz")
        for args in (("--help",), ("--version",), (), ("events", self.artifact_id)):
            for unbuffered in (False, True):
                with self.subTest(args=args, unbuffered=unbuffered):
                    self.assert_closed_pipe(
                        *args, archive=archive, unbuffered=unbuffered
                    )

    def test_normal_json_and_help_outputs_remain_usable(self):
        result = subprocess.run(
            self.command("events", self.artifact_id),
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertGreater(len(result.stdout), 1_000_000)
        data = json.loads(result.stdout)
        self.assertEqual(len(data["events"]), 1000)
        self.assertEqual(data["events"][0]["value"]["message"], "x" * 1024)
        self.assertFalse(data["truncated"])
        help_result = subprocess.run(
            self.command("--help"), capture_output=True, timeout=15, check=False
        )
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn(b"usage:", help_result.stdout.lower())


class OtherOutputErrorTests(unittest.TestCase):
    def test_main_none_does_not_close_caller_owned_original_stdout(self):
        class ClosedPipe(io.StringIO):
            writes = 0

            def write(self, _value):
                self.writes += 1
                raise BrokenPipeError(errno.EPIPE, "output pipe closed")

        output = ClosedPipe()
        with (
            patch.object(sys, "stdout", output),
            patch.object(sys, "__stdout__", output),
            patch.object(sys, "argv", ["signaltrail", "list"]),
            patch("signaltrail.cli.execute", return_value={"result": "ok"}),
        ):
            try:
                cli.main()
            except BrokenPipeError:
                pass
            self.assertGreater(output.writes, 0)
            self.assertFalse(output.closed)

    def test_broken_stderr_during_error_is_not_mistaken_for_stdout(self):
        class ClosedPipe(io.StringIO):
            def write(self, _value):
                raise BrokenPipeError(errno.EPIPE, "stderr pipe closed")

        with (
            redirect_stdout(io.StringIO()),
            redirect_stderr(ClosedPipe()),
            patch("signaltrail.cli.execute", side_effect=ValueError("failure")),
            self.assertRaises(BrokenPipeError),
        ):
            cli.main(["list"])

    def test_help_and_version_do_not_hide_other_output_errors(self):
        class FullOutput(io.StringIO):
            def write(self, _value):
                raise OSError(errno.ENOSPC, "output full")

        for args in (["--help"], ["--version"], ["inspect", "--help"]):
            with self.subTest(args=args), redirect_stdout(FullOutput()):
                try:
                    cli.main(args)
                except OSError as exc:
                    self.assertEqual(exc.errno, errno.ENOSPC)
                except SystemExit as exc:
                    self.fail(f"argparse hid output error and exited: {exc.code}")
                else:
                    self.fail("output error was swallowed")

    def test_non_broken_pipe_output_errors_propagate(self):
        class FullOutput(io.StringIO):
            def write(self, _value):
                raise OSError(errno.ENOSPC, "output full")

        with (
            redirect_stdout(FullOutput()),
            patch("signaltrail.cli.execute", return_value={"result": "ok"}),
            self.assertRaises(OSError) as caught,
        ):
            cli.main(["list"])
        self.assertEqual(caught.exception.errno, errno.ENOSPC)

    def test_non_broken_pipe_flush_errors_propagate(self):
        class FullOutput(io.StringIO):
            def flush(self):
                raise OSError(errno.ENOSPC, "output full")

        with (
            redirect_stdout(FullOutput()),
            patch("signaltrail.cli.execute", return_value={"result": "ok"}),
            self.assertRaises(OSError) as caught,
        ):
            cli.main(["list"])
        self.assertEqual(caught.exception.errno, errno.ENOSPC)


if __name__ == "__main__":
    unittest.main()

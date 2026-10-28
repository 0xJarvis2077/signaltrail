"""Tests of the initial offline entry point and build."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent


class BaselineTests(unittest.TestCase):
    def run_python(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-S", *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_module_version_and_help(self) -> None:
        version = self.run_python("-m", "signaltrail", "--version")
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), "0.1.0")
        help_result = self.run_python("-m", "signaltrail", "--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("offline workspace", help_result.stdout)

    def test_unknown_argument_is_rejected(self) -> None:
        result = self.run_python("-m", "signaltrail", "--unknown")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unrecognized arguments", result.stderr)

    def test_offline_zipapp_runs_outside_source_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "signaltrail.pyz"
            build = self.run_python("tools/build.py", "--output", str(executable))
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run(
                [sys.executable, "-S", str(executable), "--version"],
                cwd=temporary,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "0.1.0")


if __name__ == "__main__":
    unittest.main()

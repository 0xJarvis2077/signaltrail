"""Exercise history verification against disposable local Git repositories."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from tools.verify_stage import StageVerificationError, _safe_extract, verify_stage


PASSING_OLD_TEST = """import unittest
class Gate(unittest.TestCase):
    def test_behavior(self):
        self.assertTrue(True)
"""

GATE_TEST = """import unittest
import feature
class Gate(unittest.TestCase):
    def test_behavior(self):
        self.assertTrue(feature.enabled())
"""


class VerifyStageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.write("feature.py", "def enabled():\n    return False\n")
        self.write("tests/test_gate.py", PASSING_OLD_TEST)
        self.start = self.commit("initial feature")
        self.write("feature.py", "def enabled():\n    return True\n")
        self.write("tests/test_gate.py", GATE_TEST)
        self.end = self.commit("enable feature")

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.repo), "-c", "user.name=Tester",
             "-c", "user.email=test@example.invalid", *args],
            check=True, text=True, capture_output=True,
        ).stdout.strip()

    def write(self, name, data):
        target = self.repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def test_same_end_test_fails_before_and_passes_after(self):
        # The original start-version test would pass, so this proves it is
        # actually replaced by the identical end-version test.
        result = verify_stage(self.repo, self.start, self.end, "tests/test_gate.py")
        self.assertTrue(result["passed"], result)
        self.assertEqual(result["start"], self.start)
        self.assertEqual(result["end"], self.end)
        self.assertNotEqual(result["start_result"]["exit_code"], 0)
        self.assertEqual(result["end_result"]["exit_code"], 0)
        self.assertEqual(result["start_result"]["test_result"]["count"], 1)
        self.assertEqual(result["start_result"]["test_result"]["ids_sha256"],
                         result["end_result"]["test_result"]["ids_sha256"])
        self.assertIn("FAIL", result["start_result"]["stderr"])
        self.assertEqual(self.git("rev-parse", "HEAD"), self.end)
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual((self.repo / "tests/test_gate.py").read_text(), GATE_TEST)

    def test_cli_emits_json_with_full_shas(self):
        tool = Path(__file__).resolve().parents[1] / "tools/verify_stage.py"
        result = subprocess.run(
            [sys.executable, "-S", str(tool), self.start[:12], self.end[:12],
             "tests/test_gate.py", "--repo", str(self.repo)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual((report["start"], report["end"]), (self.start, self.end))

    def test_end_test_failure_is_not_a_valid_stage(self):
        self.write("tests/test_gate.py", PASSING_OLD_TEST.replace("assertTrue(True)", "assertTrue(False)"))
        end = self.commit("test fails")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertFalse(result["passed"])
        self.assertEqual(result["error"], "the start test must fail and the end test must pass")
        self.assertNotEqual(result["end_result"]["exit_code"], 0)

    def test_start_must_fail(self):
        self.write("tests/test_gate.py", PASSING_OLD_TEST)
        end = self.commit("test does not cover change")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertFalse(result["passed"])
        self.assertEqual(result["start_result"]["exit_code"], 0)

    def test_start_error_does_not_count_as_an_assertion_failure(self):
        self.write("tests/test_gate.py", """import unittest
import feature
class Gate(unittest.TestCase):
    def test_assertion(self):
        self.assertTrue(feature.enabled())
    def test_error(self):
        if not feature.enabled():
            raise RuntimeError('broken setup')
        self.assertTrue(True)
""")
        end = self.commit("error before and pass after")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertFalse(result["passed"])
        self.assertEqual(result["start_result"]["test_result"]["failures"], 1)
        self.assertEqual(result["start_result"]["test_result"]["errors"], 1)
        self.assertEqual(result["end_result"]["exit_code"], 0)
        self.assertIn("assertion failure and no errors", result["error"])

    def test_end_cannot_skip_the_previously_failing_test(self):
        self.write("tests/test_gate.py", """import unittest
import feature
class Gate(unittest.TestCase):
    def test_behavior(self):
        if feature.enabled():
            self.skipTest('not implemented')
        self.assertTrue(False)
    def test_other(self):
        self.assertTrue(True)
""")
        end = self.commit("skip the failing test")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertFalse(result["passed"])
        self.assertEqual(result["start_result"]["test_result"]["failures"], 1)
        self.assertEqual(result["end_result"]["test_result"]["skipped"], 1)
        self.assertIn("without skips", result["error"])

    def test_end_expected_failure_is_not_a_passing_test(self):
        self.write("tests/test_gate.py", """import unittest
import feature
class Gate(unittest.TestCase):
    @unittest.expectedFailure if feature.enabled() else (lambda fn: fn)
    def test_behavior(self):
        self.assertTrue(False)
""")
        end = self.commit("mark the failing test expected")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertFalse(result["passed"])
        self.assertEqual(result["start_result"]["test_result"]["failures"], 1)
        self.assertEqual(result["end_result"]["test_result"]["expected_failures"], 1)
        self.assertIn("expected failures", result["error"])

    def test_empty_or_unloadable_test_suite_is_rejected(self):
        for source in ("x = 1\n", "import missing_module\n"):
            self.write("tests/test_gate.py", source)
            end = self.commit("test cannot run")
            with self.subTest(source=source):
                result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
                self.assertFalse(result["passed"])
                self.assertIn("nonempty unittest suite", result["error"])

    def test_different_collected_cases_do_not_count_as_same_test(self):
        self.write("tests/test_gate.py", """import unittest
import feature
class Gate(unittest.TestCase):
    if feature.enabled():
        def test_after(self): self.assertTrue(True)
    else:
        def test_before(self): self.assertTrue(False)
""")
        end = self.commit("conditional tests")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertFalse(result["passed"])
        self.assertIn("collected test cases differ", result["error"])

    def test_large_output_is_truncated_without_losing_test_metadata(self):
        self.write("tests/test_gate.py", GATE_TEST.replace(
            "self.assertTrue(feature.enabled())",
            "print('x' * 140000, file=__import__('sys').stderr); self.assertTrue(feature.enabled())",
        ))
        end = self.commit("verbose acceptance test")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertTrue(result["passed"], result["error"])
        self.assertTrue(result["start_result"]["output_truncated"])
        self.assertEqual(result["end_result"]["test_result"]["count"], 1)

    def test_all_skipped_tests_are_not_sufficient_evidence(self):
        self.write("tests/test_gate.py", """import unittest
class Gate(unittest.TestCase):
    @unittest.skip('not available')
    def test_skipped(self): pass
""")
        end = self.commit("skipped test")
        result = verify_stage(self.repo, self.start, end, "tests/test_gate.py")
        self.assertFalse(result["passed"])
        self.assertIn("at least one test must run", result["error"])

    def test_test_timeout_is_reported(self):
        self.write("tests/test_gate.py", """import time, unittest
class Gate(unittest.TestCase):
    def test_wait(self): time.sleep(10)
""")
        end = self.commit("slow test")
        with self.assertRaisesRegex(StageVerificationError, "timed out"):
            verify_stage(self.repo, self.start, end, "tests/test_gate.py", timeout=1)

    def test_rejects_same_or_unrelated_commits(self):
        with self.assertRaisesRegex(StageVerificationError, "distinct ancestor"):
            verify_stage(self.repo, self.start, self.start, "tests/test_gate.py")
        self.git("checkout", "--orphan", "unrelated")
        self.git("rm", "-rf", ".")
        self.write("unrelated.py", "x = 1\n")
        unrelated = self.commit("unrelated")
        with self.assertRaisesRegex(StageVerificationError, "distinct ancestor"):
            verify_stage(self.repo, self.start, unrelated, "tests/test_gate.py")

    def test_rejects_unsafe_or_absent_test_path(self):
        for path in ("../test.py", "/tmp/test.py", "a\\test.py", "bad.txt"):
            with self.subTest(path=path), self.assertRaises(StageVerificationError):
                verify_stage(self.repo, self.start, self.end, path)
        with self.assertRaisesRegex(StageVerificationError, "must exist"):
            verify_stage(self.repo, self.start, self.end, "tests/missing.py")

    def test_rejects_invalid_revision_and_timeout(self):
        with self.assertRaisesRegex(StageVerificationError, "commit IDs"):
            verify_stage(self.repo, "--help", self.end, "tests/test_gate.py")
        with self.assertRaisesRegex(StageVerificationError, "timeout"):
            verify_stage(self.repo, self.start, self.end, "tests/test_gate.py", timeout=0)


class ArchiveSafetyTests(unittest.TestCase):
    def archive(self, name, *, symlink=False):
        result = io.BytesIO()
        with tarfile.open(fileobj=result, mode="w") as tar:
            item = tarfile.TarInfo(name)
            if symlink:
                item.type = tarfile.SYMTYPE
                item.linkname = "/tmp"
                tar.addfile(item)
            else:
                payload = b"sample"
                item.size = len(payload)
                tar.addfile(item, io.BytesIO(payload))
        result.seek(0)
        return result

    def test_refuses_traversal_absolute_paths_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, symlink in (("../escape", False), ("/absolute", False), ("alias", True)):
                with self.subTest(name=name), self.assertRaises(StageVerificationError):
                    _safe_extract(self.archive(name, symlink=symlink), Path(directory))

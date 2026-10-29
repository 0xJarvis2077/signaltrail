"""Run the exact same end-version unittest against two Git snapshots.

This tool is offline and never checks out or modifies the current worktree.
The supplied test file is executable Python and must be trusted by the caller.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, BinaryIO


MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 20_000
MAX_OUTPUT_BYTES = 128 * 1024


class StageVerificationError(Exception):
    """A stage cannot be safely or meaningfully verified."""


_RUNNER = r'''
import hashlib
import importlib.util
import json
import os
import sys
import unittest

path = sys.argv[1]
sys.path.insert(0, os.getcwd())
sys.path.insert(1, os.path.dirname(path))
spec = importlib.util.spec_from_file_location("signaltrail_stage_acceptance", path)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
suite = unittest.defaultTestLoader.loadTestsFromModule(module)
def ids(group):
    for test in group:
        if isinstance(test, unittest.TestSuite):
            yield from ids(test)
        else:
            yield test.id()
names = sorted(ids(suite))
if not names:
    print("No unittest cases were collected", file=sys.stderr)
    sys.exit(2)
result = unittest.TextTestRunner(verbosity=2).run(suite)
meta = {"count": result.testsRun, "skipped": len(result.skipped),
        "failures": len(result.failures), "errors": len(result.errors),
        "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses),
        "ids_sha256": hashlib.sha256(json.dumps(names).encode("utf-8")).hexdigest()}
with open(sys.argv[2], "x", encoding="utf-8") as output:
    json.dump(meta, output, sort_keys=True)
sys.exit(0 if result.wasSuccessful() else 1)
'''


def _relative_path(value: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise StageVerificationError("test path must be a safe relative POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in (".", "..") for part in path.parts):
        raise StageVerificationError("test path must be a safe relative POSIX path")
    if not path.parts or path.suffix != ".py":
        raise StageVerificationError("test path must name a Python file")
    return path


def _run_git(repo: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args], capture_output=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StageVerificationError(f"could not execute Git: {exc}") from exc
    if check and result.returncode:
        detail = result.stderr.decode("utf-8", "replace").strip()[:1000]
        raise StageVerificationError(f"Git failed: {detail or result.returncode}")
    return result


def _resolve_commit(repo: Path, ref: str) -> str:
    if not isinstance(ref, str) or not re.fullmatch(r"[0-9a-fA-F]{7,64}", ref):
        raise StageVerificationError("start and end must be hexadecimal commit IDs")
    result = _run_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    resolved = result.stdout.decode("ascii", "strict").strip()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", resolved):
        raise StageVerificationError("Git returned an invalid full commit ID")
    return resolved


def _safe_extract(source: BinaryIO, destination: Path) -> None:
    """Extract only bounded ordinary files/directories and reject links."""
    try:
        with tarfile.open(fileobj=source, mode="r:") as archive:
            members = archive.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise StageVerificationError("archive contains too many entries")
            seen: set[PurePosixPath] = set()
            total = 0
            for member in members:
                if "\\" in member.name or "\x00" in member.name:
                    raise StageVerificationError("archive contains an unsafe path")
                name = PurePosixPath(member.name)
                if name.is_absolute() or not name.parts or ".." in name.parts:
                    raise StageVerificationError("archive contains an unsafe path")
                if name in seen:
                    raise StageVerificationError("archive contains a duplicate path")
                seen.add(name)
                if not (member.isfile() or member.isdir()):
                    raise StageVerificationError("archive contains a link or special file")
                if member.size > MAX_MEMBER_BYTES:
                    raise StageVerificationError("archive member exceeds size limit")
                total += member.size
                if total > MAX_ARCHIVE_BYTES:
                    raise StageVerificationError("archive contents exceed size limit")
                target = destination.joinpath(*name.parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                input_file = archive.extractfile(member)
                if input_file is None:
                    raise StageVerificationError("cannot read archived file")
                with input_file, target.open("xb") as output:
                    while chunk := input_file.read(1024 * 1024):
                        output.write(chunk)
    except StageVerificationError:
        raise
    except (OSError, tarfile.TarError, ValueError) as exc:
        raise StageVerificationError(f"cannot safely unpack archive: {exc}") from exc


def _archive(repo: Path, commit: str, destination: Path) -> None:
    with tempfile.TemporaryFile() as archive_file, tempfile.TemporaryFile() as errors:
        try:
            result = subprocess.run(
                ["git", "-C", str(repo), "archive", "--format=tar", commit],
                stdout=archive_file, stderr=errors, timeout=60, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise StageVerificationError(f"could not create Git archive: {exc}") from exc
        if result.returncode:
            errors.seek(0)
            detail = errors.read(1000).decode("utf-8", "replace").strip()
            raise StageVerificationError(f"Git archive failed: {detail}")
        if archive_file.tell() > MAX_ARCHIVE_BYTES:
            raise StageVerificationError("Git archive exceeds size limit")
        archive_file.seek(0)
        _safe_extract(archive_file, destination)


def _read_output(file: BinaryIO) -> tuple[str, bool]:
    file.seek(0)
    data = file.read(MAX_OUTPUT_BYTES + 1)
    return data[:MAX_OUTPUT_BYTES].decode("utf-8", "replace"), len(data) > MAX_OUTPUT_BYTES


def _run_test(snapshot: Path, test_path: PurePosixPath, timeout: int) -> dict[str, Any]:
    target = snapshot.joinpath(*test_path.parts)
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    environment.pop("PYTHONHOME", None)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    with tempfile.TemporaryDirectory(prefix="signaltrail-test-result-") as result_dir, \
            tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        metadata_path = Path(result_dir) / "result.json"
        try:
            result = subprocess.run(
                [sys.executable, "-S", "-c", _RUNNER, str(target), str(metadata_path)],
                cwd=snapshot, env=environment, stdout=stdout, stderr=stderr,
                timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise StageVerificationError(f"test timed out after {timeout} seconds") from exc
        except OSError as exc:
            raise StageVerificationError(f"could not execute test: {exc}") from exc
        out, out_truncated = _read_output(stdout)
        err, err_truncated = _read_output(stderr)
        try:
            meta = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            meta = None
    return {
        "exit_code": result.returncode, "test_result": meta,
        "stdout": out, "stderr": err, "output_truncated": out_truncated or err_truncated,
    }


def verify_stage(repo: Path, start: str, end: str, test_path: str, *, timeout: int = 60) -> dict[str, Any]:
    """Compare one end-version unittest file at two ancestor-related commits."""
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise StageVerificationError("timeout must be between 1 and 3600 seconds")
    repo = Path(repo).resolve()
    path = _relative_path(test_path)
    start_id, end_id = _resolve_commit(repo, start), _resolve_commit(repo, end)
    ancestor = _run_git(repo, ["merge-base", "--is-ancestor", start_id, end_id], check=False)
    if ancestor.returncode == 1 or start_id == end_id:
        raise StageVerificationError("start must be a distinct ancestor of end")
    if ancestor.returncode:
        raise StageVerificationError("Git could not check commit ancestry")
    with tempfile.TemporaryDirectory(prefix="signaltrail-stage-") as temporary:
        root = Path(temporary)
        before, after = root / "start", root / "end"
        before.mkdir()
        after.mkdir()
        _archive(repo, start_id, before)
        _archive(repo, end_id, after)
        target = after.joinpath(*path.parts)
        if not target.is_file() or target.is_symlink():
            raise StageVerificationError("the test file must exist at the end commit")
        test_bytes = target.read_bytes()
        if len(test_bytes) > MAX_MEMBER_BYTES:
            raise StageVerificationError("test file exceeds size limit")
        start_target = before.joinpath(*path.parts)
        try:
            start_target.parent.mkdir(parents=True, exist_ok=True)
            start_target.write_bytes(test_bytes)
        except OSError as exc:
            raise StageVerificationError(f"cannot install test into start snapshot: {exc}") from exc
        before_result = _run_test(before, path, timeout)
        after_result = _run_test(after, path, timeout)
    before_meta, after_meta = before_result["test_result"], after_result["test_result"]
    error = None
    if not isinstance(before_meta, dict) or not isinstance(after_meta, dict):
        error = "the same nonempty unittest suite must load and finish at both revisions"
    elif before_meta["ids_sha256"] != after_meta["ids_sha256"]:
        error = "the collected test cases differ between revisions"
    elif before_meta["count"] == before_meta["skipped"] or after_meta["count"] == after_meta["skipped"]:
        error = "at least one test must run at each revision"
    elif before_meta["errors"] or not before_meta["failures"] or before_meta["unexpected_successes"]:
        error = "the start must have an assertion failure and no errors or unexpected successes"
    elif after_meta["skipped"] or after_meta["expected_failures"]:
        error = "the end tests must pass without skips or expected failures"
    elif before_result["exit_code"] == 0 or after_result["exit_code"] != 0:
        error = "the start test must fail and the end test must pass"
    return {
        "start": start_id, "end": end_id, "test_path": str(path),
        "test_sha256": hashlib.sha256(test_bytes).hexdigest(),
        "start_result": before_result, "end_result": after_result,
        "passed": error is None, "error": error,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("start", help="starting commit ID")
    parser.add_argument("end", help="ending commit ID")
    parser.add_argument("test_path", help="end-version unittest path relative to repository")
    parser.add_argument("--repo", default=".", help="local repository path")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per test run")
    args = parser.parse_args(argv)
    try:
        result = verify_stage(Path(args.repo), args.start, args.end, args.test_path, timeout=args.timeout)
    except StageVerificationError as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

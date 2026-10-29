"""Configuration input is bounded and rejects ambiguous JSON."""

import errno
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from signaltrail.configio import load_config


class ConfigIoTests(unittest.TestCase):
    def test_valid_object_and_size_boundary(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_bytes(b'{"x":1}')
            self.assertEqual(load_config(path, max_bytes=7), {"x": 1})
            with self.assertRaisesRegex(ValueError, "byte limit"):
                load_config(path, max_bytes=6)

    def test_ambiguous_and_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for source in (b'{"x":{"a":1,"a":2}}', b'{"x":NaN}', b"[]", b"\xff", b"{"):
                with self.subTest(source=source):
                    path.write_bytes(source)
                    with self.assertRaises(ValueError):
                        load_config(path)

    def make_fifo(self, path):
        try:
            os.mkfifo(path)
        except OSError as exc:
            if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EPERM, errno.EACCES):
                self.skipTest(f"FIFO unavailable in test directory: {exc}")
            raise

    def assert_fifo_rejected_promptly(self, path):
        code = (
            "import sys\n"
            "from signaltrail.configio import load_config\n"
            "try:\n"
            "    load_config(sys.argv[1])\n"
            "except ValueError as exc:\n"
            "    print(exc)\n"
            "else:\n"
            "    raise SystemExit('FIFO was accepted')\n"
        )
        result = subprocess.run(
            [sys.executable, "-S", "-c", code, str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("regular file", result.stdout)

    @unittest.skipUnless(
        hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"),
        "requires FIFO and nonblocking file-open support",
    )
    def test_fifo_rejected_promptly_with_and_without_writer(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.fifo"
            self.make_fifo(path)
            for with_writer in (False, True):
                with self.subTest(with_writer=with_writer):
                    writer = (
                        os.open(path, os.O_RDWR | os.O_NONBLOCK)
                        if with_writer
                        else None
                    )
                    try:
                        self.assert_fifo_rejected_promptly(path)
                    finally:
                        if writer is not None:
                            os.close(writer)

    @unittest.skipUnless(
        hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK") and hasattr(os, "symlink"),
        "requires FIFO, symlink and nonblocking file-open support",
    )
    def test_symlink_to_fifo_without_writer_is_rejected_promptly(self):
        with tempfile.TemporaryDirectory() as folder:
            fifo = Path(folder) / "config.fifo"
            self.make_fifo(fifo)
            link = Path(folder) / "config-link"
            try:
                link.symlink_to(fifo)
            except OSError as exc:
                if exc.errno in (
                    errno.ENOSYS,
                    errno.EOPNOTSUPP,
                    errno.EPERM,
                    errno.EACCES,
                ):
                    self.skipTest(f"symlinks unavailable in test directory: {exc}")
                raise
            self.assert_fifo_rejected_promptly(link)

    def test_directory_and_character_device_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "regular file"):
                load_config(Path(folder))
            device = Path("/dev/null")
            if device.exists() and stat.S_ISCHR(device.stat().st_mode):
                with self.assertRaisesRegex(ValueError, "regular file"):
                    load_config(device)

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlink support")
    def test_symlink_to_regular_file_remains_supported(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text('{"x": 1}', encoding="utf-8")
            link = Path(folder) / "config-link.json"
            link.symlink_to(path)
            self.assertEqual(load_config(link), {"x": 1})

    def test_missing_nonblocking_support_fails_before_open(self):
        with (
            patch("signaltrail.configio.os.O_NONBLOCK", 0, create=True),
            patch("signaltrail.configio.os.open") as opener,
        ):
            with self.assertRaisesRegex(ValueError, "O_NONBLOCK"):
                load_config("unused.json")
            opener.assert_not_called()

    def test_descriptor_closed_on_success_and_validation_failures(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for content, max_bytes in ((b'{"x":1}', 7), (b"{", 7), (b'{"x":1}', 6)):
                with self.subTest(content=content, max_bytes=max_bytes):
                    path.write_bytes(content)
                    descriptors = []
                    real_open = os.open

                    def capture_open(
                        *args, real_open=real_open, descriptors=descriptors
                    ):
                        descriptor = real_open(*args)
                        descriptors.append(descriptor)
                        return descriptor

                    with patch(
                        "signaltrail.configio.os.open", side_effect=capture_open
                    ):
                        if content == b'{"x":1}' and max_bytes == 7:
                            self.assertEqual(load_config(path, max_bytes), {"x": 1})
                        else:
                            with self.assertRaises(ValueError):
                                load_config(path, max_bytes)
                    self.assertEqual(len(descriptors), 1)
                    with self.assertRaises(OSError) as error:
                        os.fstat(descriptors[0])
                    self.assertEqual(error.exception.errno, errno.EBADF)

    def test_descriptor_closed_if_fdopen_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text("{}", encoding="utf-8")
            descriptors = []
            real_open = os.open

            def capture_open(*args):
                descriptor = real_open(*args)
                descriptors.append(descriptor)
                return descriptor

            with (
                patch("signaltrail.configio.os.open", side_effect=capture_open),
                patch("signaltrail.configio.os.fdopen", side_effect=OSError("failed")),
                self.assertRaisesRegex(OSError, "failed"),
            ):
                load_config(path)
            self.assertEqual(len(descriptors), 1)
            with self.assertRaises(OSError) as error:
                os.fstat(descriptors[0])
            self.assertEqual(error.exception.errno, errno.EBADF)

    def test_descriptor_closed_if_fstat_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text("{}", encoding="utf-8")
            descriptors = []
            real_open = os.open

            def capture_open(*args):
                descriptor = real_open(*args)
                descriptors.append(descriptor)
                return descriptor

            with (
                patch("signaltrail.configio.os.open", side_effect=capture_open),
                patch("signaltrail.configio.os.fstat", side_effect=OSError("failed")),
                self.assertRaisesRegex(OSError, "failed"),
            ):
                load_config(path)
            self.assertEqual(len(descriptors), 1)
            with self.assertRaises(OSError) as error:
                os.fstat(descriptors[0])
            self.assertEqual(error.exception.errno, errno.EBADF)


if __name__ == "__main__":
    unittest.main()

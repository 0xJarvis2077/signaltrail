"""Receipt decoding, type-exact comparison, and file safety."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from signaltrail.bundle_compare.receipt import read_receipt, same_receipt


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "receipt.json"

    def read(self, data: bytes):
        self.path.write_bytes(data)
        return read_receipt(self.path)

    def test_json_object_and_order_and_whitespace_are_equivalent(self):
        first = self.read(b'{ "nested": {"b": [3, false], "a": "ok"}, "x": null }')
        second = self.read(b'{"x":null,"nested":{"a":"ok","b":[3,false]}}')
        self.assertTrue(same_receipt(first, second))
        self.assertEqual(first["nested"]["b"], [3, False])
        self.assertFalse(same_receipt(first, {"x": None}))

    def test_booleans_and_integers_are_not_equivalent_even_in_nested_arrays(self):
        self.assertFalse(same_receipt({"v": True}, {"v": 1}))
        self.assertFalse(same_receipt({"v": [False]}, {"v": [0]}))
        self.assertFalse(same_receipt({"v": 1}, {"v": 1.0}))
        self.assertTrue(same_receipt({"v": [True, 1]}, {"v": [True, 1]}))

    def test_rejects_duplicate_nested_keys_and_nonfinite_numbers(self):
        for payload in (
            b'{"outer":{"x":1,"x":2}}',
            b'{"v":NaN}',
            b'{"v":Infinity}',
            b'{"v":-Infinity}',
            b'{"v":1e999}',
            b'{"v":1.0}',
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.read(payload)

    def test_rejects_bad_utf8_empty_and_non_object_roots(self):
        for payload in (b"\xff", b"", b"[]", b"null", b"1", b'"x"', b"{} trailing"):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.read(payload)
        self.assertEqual(self.read(b"{}"), {})

    def test_budget_is_enforced_on_read_and_comparison(self):
        with patch("signaltrail.bundle_compare.receipt.MAX_RECEIPT_BYTES", 8):
            self.assertEqual(self.read(b'{"a":1} '), {"a": 1})
            with self.assertRaisesRegex(ValueError, "byte limit"):
                self.read(b'{"a":1}  ')
            with self.assertRaisesRegex(ValueError, "byte limit"):
                same_receipt({"large": "value"}, {})

    def test_missing_safety_flags_fail_before_opening_any_path(self):
        for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
            for value in (None, 0):
                fake_os = Mock(wraps=os)
                setattr(fake_os, flag, value)
                with (
                    self.subTest(flag=flag, value=value),
                    patch("signaltrail.safeio.os", fake_os),
                    self.assertRaisesRegex(
                        ValueError, "requires O_NOFOLLOW and O_NONBLOCK"
                    ),
                ):
                    read_receipt(self.path)
                fake_os.open.assert_not_called()

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires O_NOFOLLOW")
    def test_symbolic_link_is_rejected(self):
        self.path.write_text("{}", encoding="utf-8")
        link = self.path.with_name("link")
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            read_receipt(link)

    @unittest.skipUnless(
        hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires nonblocking FIFO"
    )
    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        os.mkfifo(self.path)
        script = (
            "import sys; from pathlib import Path; "
            "from signaltrail.bundle_compare.receipt import read_receipt; "
            "read_receipt(Path(sys.argv[1]))"
        )
        result = subprocess.run(
            [sys.executable, "-c", script, str(self.path)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("regular file", result.stderr)

    def test_descriptor_closed_when_stat_or_decode_fails(self):
        self.path.write_bytes(b"\xff")
        descriptors = []
        original_open = os.open

        def tracked_open(*args, **kwargs):
            descriptor = original_open(*args, **kwargs)
            descriptors.append(descriptor)
            return descriptor

        with (
            patch("signaltrail.safeio.os.open", side_effect=tracked_open),
            self.assertRaises(ValueError),
        ):
            read_receipt(self.path)
        with self.assertRaises(OSError):
            os.fstat(descriptors[-1])
        with (
            patch("signaltrail.safeio.os.open", side_effect=tracked_open),
            patch(
                "signaltrail.safeio.os.fstat",
                side_effect=OSError("stat failed"),
            ),
            self.assertRaises(OSError),
        ):
            read_receipt(self.path)
        with self.assertRaises(OSError):
            os.fstat(descriptors[-1])


if __name__ == "__main__":
    unittest.main()

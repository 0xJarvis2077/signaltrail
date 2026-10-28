"""Streaming logfmt contracts and invalid-input boundaries."""

import tempfile
import unittest
from pathlib import Path

from signaltrail.ingest import (
    InputFormatError,
    InputLimitError,
    ParseLimits,
    open_source,
)
from signaltrail.ingest.lines import BoundedLines
from signaltrail.ingest.logfmt import read_logfmt


class LogfmtTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "events.log"

    def read(self, content: bytes, limits: ParseLimits | None = None):
        self.path.write_bytes(content)
        limits = limits or ParseLimits()
        with (
            open_source(self.path, limits) as snapshot,
            snapshot.path.open("rb") as stream,
        ):
            return list(read_logfmt(BoundedLines(stream, snapshot, limits), limits))

    def test_quoted_values_and_unquoted_values_remain_text(self) -> None:
        records = self.read(
            b'host=001 count=7 url=https://a.test?q=one level=warn msg="hello world"\n'
            b'empty= escaped="line\\nnext \\"quoted\\" \\\\path"\r\n'
        )
        self.assertEqual([r.line for r in records], [1, 2])
        self.assertEqual(
            records[0].value,
            {
                "host": "001",
                "count": "7",
                "url": "https://a.test?q=one",
                "level": "warn",
                "msg": "hello world",
            },
        )
        self.assertEqual(
            records[1].value, {"empty": "", "escaped": 'line\nnext "quoted" \\path'}
        )

    def test_malformed_and_duplicate_keys_are_rejected(self) -> None:
        for source in (
            b"\n",
            b"foo\n",
            b"=x\n",
            b"key=x key=y\n",
            b'a="oops\n',
            b'a="bad\\q"\n',
            b'a="quoted"suffix\n',
            b'a=quote"x\n',
            b"a=\\x\n",
        ):
            with self.subTest(source=source), self.assertRaises(InputFormatError):
                self.read(source)

    def test_budget_violations_are_not_silently_truncated(self) -> None:
        for source, limits in (
            (b"a=1 b=2\n", ParseLimits(max_fields=1)),
            (b"a=1234\n", ParseLimits(max_field_bytes=3)),
            (b"a=1\nb=2\n", ParseLimits(max_records=1)),
            (b"a=1234\n", ParseLimits(max_line_bytes=5)),
            (b"a=1234\n", ParseLimits(max_record_bytes=5)),
            (b"a=1 b=2\n", ParseLimits(max_nodes=2)),
        ):
            with self.subTest(source=source), self.assertRaises(InputLimitError):
                self.read(source, limits)

    def test_changed_snapshot_is_detected_on_exhaustion(self) -> None:
        self.path.write_bytes(b"x=1\n")
        limits = ParseLimits()
        with open_source(self.path, limits) as snapshot:
            snapshot.path.write_bytes(b"x=2\n")
            with (
                snapshot.path.open("rb") as stream,
                self.assertRaisesRegex(InputFormatError, "changed"),
            ):
                list(read_logfmt(BoundedLines(stream, snapshot, limits), limits))

    def test_only_crlf_terminator_is_removed(self) -> None:
        self.assertEqual(self.read(b"value=ok\r\n")[0].value, {"value": "ok"})
        with self.assertRaises(InputFormatError):
            self.read(b"value=bad\r")


if __name__ == "__main__":
    unittest.main()

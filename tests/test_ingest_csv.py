import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from signaltrail.ingest import (
    InputFormatError,
    InputLimitError,
    ParseLimits,
    open_source,
    parse_source,
)


class CsvTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "source.csv"

    def read(self, data: bytes, limits: ParseLimits | None = None):
        self.source.write_bytes(data)
        limits = limits or ParseLimits()
        with open_source(self.source, limits) as snapshot:
            return list(parse_source(snapshot, "csv", limits))

    def test_preserves_strings_and_multiline_start_lines(self):
        rows = self.read(
            b'\xef\xbb\xbfid,text\r\n001,"first\r\nsecond"\r\n002,"a,b"\r\n'
        )
        self.assertEqual([row.line for row in rows], [2, 4])
        self.assertEqual(rows[0].value, {"id": "001", "text": "first\r\nsecond"})
        self.assertEqual(rows[1].value, {"id": "002", "text": "a,b"})

    def test_rejects_invalid_headers_rows_and_utf8(self):
        for data in (
            b"",
            b",name\nx,y\n",
            b"id,id\nx,y\n",
            b"id,name\nx\n",
            b"id,name\nx,y,z\n",
            b'id,name\nx,"unfinished\n',
            b"id\n\xff\n",
            b"id\nx\x00y\n",
        ):
            with self.subTest(data=data), self.assertRaises(InputFormatError):
                self.read(data)

    def test_enforces_field_and_multiline_record_budgets(self):
        cases = [
            (b"a,b\nx,y\n", ParseLimits(max_fields=1)),
            (b"field\nlong\n", ParseLimits(max_field_bytes=4)),
            (b"a\nx\ny\n", ParseLimits(max_records=1)),
            (b'a\n"xx\nyy"\n', ParseLimits(max_record_bytes=6)),
            (b"a\nxxxx\n", ParseLimits(max_line_bytes=4)),
        ]
        for data, limits in cases:
            with self.subTest(data=data), self.assertRaises(InputLimitError):
                self.read(data, limits)

    def test_empty_table_with_header_is_valid(self):
        self.assertEqual(self.read(b"id,name\n"), [])

    def test_fails_closed_when_process_csv_limit_is_below_configured_budget(self):
        with patch("signaltrail.ingest.csv.csv.field_size_limit", return_value=8):
            with self.assertRaisesRegex(InputLimitError, "csv.field_size_limit"):
                self.read(b"id\nx\n", ParseLimits(max_field_bytes=9))
            self.assertEqual(
                self.read(b"id\nx\n", ParseLimits(max_field_bytes=8))[0].value,
                {"id": "x"},
            )

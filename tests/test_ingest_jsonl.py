import hashlib
import tempfile
import unittest
from pathlib import Path

from signaltrail.ingest import (
    InputFormatError,
    InputLimitError,
    ParseLimits,
    SourceSnapshot,
    open_source,
    parse_source,
)


class JsonlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "source"

    def read(self, data: bytes, limits: ParseLimits | None = None):
        self.source.write_bytes(data)
        limits = limits or ParseLimits()
        with open_source(self.source, limits) as snapshot:
            return list(parse_source(snapshot, "jsonl", limits))

    def test_utf8_bom_lines_and_values(self):
        rows = self.read(b'\xef\xbb\xbf{"id":"001","x":[1,true]}\r\n{"id":"002"}')
        self.assertEqual([row.line for row in rows], [1, 2])
        self.assertEqual(rows[0].value, {"id": "001", "x": [1, True]})

    def test_invalid_json_and_objects_rejected(self):
        inputs = [
            b"[]\n",
            b"null\n",
            b"\n",
            b'{"x":1,"x":2}\n',
            b'{"x":{"a":1,"a":2}}\n',
            b'{"x":NaN}\n',
            b'{"x":1e999}\n',
            b'{"x":"\\ud800"}\n',
            b'{"x":\xff}\n',
        ]
        for data in inputs:
            with self.subTest(data=data), self.assertRaises(InputFormatError):
                self.read(data)

    def test_limits_reject_nested_large_values(self):
        cases = [
            (b'{"a":{"b":1}}\n', ParseLimits(max_depth=2)),
            (b'{"a":1,"b":2}\n', ParseLimits(max_fields=1)),
            (b'{"a":[1,2,3]}\n', ParseLimits(max_nodes=4)),
            (b'{"name":"long"}\n', ParseLimits(max_field_bytes=3)),
            (b'{"a":1}\n{"a":2}\n', ParseLimits(max_records=1)),
            (b'{"a":1}\n', ParseLimits(max_line_bytes=7)),
            (b'{"a":1}\n', ParseLimits(max_record_bytes=7)),
        ]
        for data, limits in cases:
            with (
                self.subTest(data=data, limits=limits),
                self.assertRaises(InputLimitError),
            ):
                self.read(data, limits)

    def test_detects_changed_snapshot_at_eof(self):
        self.source.write_bytes(b'{"x":1}\n')
        with open_source(self.source, ParseLimits()) as snapshot:
            snapshot.path.write_bytes(b'{"x":2}\n')
            with self.assertRaisesRegex(InputFormatError, "changed"):
                list(parse_source(snapshot, "jsonl", ParseLimits()))

    def test_digest_covers_exact_source_bytes(self):
        data = b'\xef\xbb\xbf{"name":"x"}\r\n'
        self.source.write_bytes(data)
        with open_source(self.source, ParseLimits()) as snapshot:
            self.assertEqual(snapshot.sha256, hashlib.sha256(data).hexdigest())
            rows = list(parse_source(snapshot, "jsonl", ParseLimits()))
            self.assertEqual(rows[0].line, 1)

    def test_unknown_format_and_missing_snapshot(self):
        snapshot = SourceSnapshot(self.source, "x", 1)
        with self.assertRaises(InputFormatError):
            list(parse_source(snapshot, "unknown", ParseLimits()))
        with self.assertRaises(InputFormatError):
            list(parse_source(snapshot, "jsonl", ParseLimits()))

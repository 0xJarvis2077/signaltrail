"""RFC 5424 syslog parsing and structured-data boundaries."""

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
from signaltrail.ingest.syslog import read_syslog


class SyslogTests(unittest.TestCase):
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
            return list(read_syslog(BoundedLines(stream, snapshot, limits), limits))

    def test_header_nilvalues_and_empty_versus_absent_message(self) -> None:
        records = self.read(
            b"<34>1 2003-10-11T22:14:15.003Z machine su - ID47 - message\n"
            b"<0>1 - - - - - -\n<191>1 - - - - - - \n"
        )
        self.assertEqual([record.line for record in records], [1, 2, 3])
        first = records[0].value
        self.assertEqual(
            (first["priority"], first["facility"], first["severity"]), (34, 4, 2)
        )
        self.assertEqual(first["timestamp"], "2003-10-11T22:14:15.003Z")
        self.assertEqual(first["hostname"], "machine")
        self.assertIsNone(first["procid"])
        self.assertEqual(first["message"], "message")
        self.assertIsNone(records[1].value["message"])
        self.assertEqual(records[2].value["message"], "")

    def test_structured_data_preserves_duplicate_parameters_and_escapes(self) -> None:
        source = (
            b'<165>1 - host app 5 ID [one@1 a="first" a="second" '
            b'x="end\\] quote\\" back\\\\ unknown\\x"][two@2] hello\n'
        )
        data = self.read(source)[0].value
        self.assertEqual(
            data["structured_data"],
            [
                {
                    "id": "one@1",
                    "params": [
                        {"name": "a", "value": "first"},
                        {"name": "a", "value": "second"},
                        {"name": "x", "value": 'end] quote" back\\ unknown\\x'},
                    ],
                },
                {"id": "two@2", "params": []},
            ],
        )
        self.assertEqual(data["message"], "hello")

    def test_invalid_header_or_structured_data_are_rejected(self) -> None:
        inputs = [
            b"<192>1 - h a p m -\n",
            b"<01>1 - h a p m -\n",
            b"<1>2 - h a p m -\n",
            b"<1>1 2026-02-30T00:00:00Z h a p m -\n",
            b"<1>1 2026-01-01 h a p m -\n",
            b"<1>1 2026-01-01T00:00:00+00:61 h a p m -\n",
            b"<1>1 - h a p m [one][one]\n",
            b"<1>1 - h a p m [bad@no-number]\n",
            b"<1>1 - h a p m [one x=bad]\n",
            b'<1>1 - h a p m [one x="bad]value"]\n',
            b'<1>1 - h a p m [one x="open]\n',
            b"<1>1 - h a p m [ bad]\n",
            b"<1>1 - h a p m -oops\n",
        ]
        for source in inputs:
            with self.subTest(source=source), self.assertRaises(InputFormatError):
                self.read(source)

    def test_limits_apply_to_records_structured_data_and_messages(self) -> None:
        for source, limits in (
            (b"<1>1 - h a p m -\n<1>1 - h a p m -\n", ParseLimits(max_records=1)),
            (b"<1>1 - h a p m - message\n", ParseLimits(max_field_bytes=4)),
            (b"<1>1 - h a p m -\n", ParseLimits(max_line_bytes=10)),
            (b"<1>1 - h a p m -\n", ParseLimits(max_nodes=2)),
            (b'<1>1 - h a p m [x a="1"]\n', ParseLimits(max_depth=3)),
        ):
            with self.subTest(source=source), self.assertRaises(InputLimitError):
                self.read(source, limits)

    def test_utf8_and_record_numbers(self) -> None:
        source = "<1>1 - host app 7 mid - café\n<1>1 - h a p m - done\n".encode()
        records = self.read(source)
        self.assertEqual(records[0].value["message"], "café")
        self.assertEqual(records[1].line, 2)
        with self.assertRaises(InputFormatError):
            self.read(b"<1>1 - h a p m - \xff\n")

    def test_only_crlf_terminator_is_removed(self) -> None:
        records = self.read(b"<1>1 - h a p m - first\r\n<1>1 - h a p m - second\r")
        self.assertEqual(records[0].value["message"], "first")
        self.assertEqual(records[1].value["message"], "second\r")


if __name__ == "__main__":
    unittest.main()

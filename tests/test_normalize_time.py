"""Canonical timestamps, offset boundaries and failure behavior."""

import unittest

from signaltrail.normalize.time import normalize_timestamp


class NormalizeTimeTests(unittest.TestCase):
    def test_offsets_fraction_and_day_rollover(self) -> None:
        cases = {
            "2026-01-01T09:00:00+09:00": "2026-01-01T00:00:00.000000Z",
            "2025-12-31T19:00:00-05:00": "2026-01-01T00:00:00.000000Z",
            "2026-01-01T00:00:00.1234Z": "2026-01-01T00:00:00.123400Z",
            "2026-02-28T23:30:00-01:00": "2026-03-01T00:30:00.000000Z",
            "2024-02-29T23:59:59.999999Z": "2024-02-29T23:59:59.999999Z",
        }
        for input_value, expected in cases.items():
            with self.subTest(input_value=input_value):
                self.assertEqual(normalize_timestamp(input_value), expected)

    def test_invalid_values_are_rejected_without_echoing_input(self) -> None:
        values = [
            "secret",
            "2026-01-01T00:00:00",
            "2026-01-01T00:00:00-00:00",
            "2026-01-01T00:00:00+00:61",
            "2026-01-01T00:00:00+24:00",
            "2026-02-29T00:00:00Z",
            "2026-01-01T23:59:60Z",
            "2026-01-01T00:00:00.1234567Z",
            "2026-01-01t00:00:00z",
            "2026-01-01 00:00:00Z",
            "0001-01-01T00:00:00+01:00",
            "9999-12-31T23:59:59-01:00",
        ]
        for value in values:
            with self.subTest(value=value), self.assertRaises(ValueError) as caught:
                normalize_timestamp(value)
            self.assertEqual(str(caught.exception), "invalid timestamp")

    def test_non_string_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            normalize_timestamp(123)


if __name__ == "__main__":
    unittest.main()

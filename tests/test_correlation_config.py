import unittest
from dataclasses import FrozenInstanceError

from signaltrail.correlation.config import (
    CorrelationConfigError,
    parse_correlation_config,
)


class CorrelationConfigTests(unittest.TestCase):
    def test_valid_bounds_roundtrip_and_immutability(self):
        for seconds in (1, 60, 86_400):
            with self.subTest(seconds=seconds):
                data = {"version": 1, "window_seconds": seconds}
                config = parse_correlation_config(data)
                self.assertEqual(config.as_dict(), data)
                data["window_seconds"] = 2
                self.assertEqual(config.window_seconds, seconds)
                with self.assertRaises(FrozenInstanceError):
                    config.window_seconds = 3

    def test_closed_shape_version_types_and_window_bounds(self):
        for data in (
            None,
            [],
            {},
            {"version": 1},
            {"version": 1, "window_seconds": 1, "extra": 1},
            {"version": True, "window_seconds": 1},
            {"version": 2, "window_seconds": 1},
            {"version": 1, "window_seconds": 0},
            {"version": 1, "window_seconds": 86_401},
            {"version": 1, "window_seconds": True},
            {"version": 1, "window_seconds": 1.0},
        ):
            with self.subTest(data=data), self.assertRaises(CorrelationConfigError):
                parse_correlation_config(data)

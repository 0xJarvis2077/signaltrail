"""Behavioral tests for bounded, value-free event summaries."""

import json
import tracemalloc
import unittest
from datetime import UTC, datetime

from signaltrail.normalize.time import normalize_timestamp
from signaltrail.profile import ProfileError, ProfileLimits, profile_events


class ProfileTests(unittest.TestCase):
    def test_nested_fields_presence_null_and_types(self) -> None:
        events = [
            {"actor": {"id": "private", "ok": True}, "n": None},
            {"actor": {"id": 7}, "n": 1.5},
            {"actor": None, "list": [{"secret": "not indexed"}]},
        ]
        report = profile_events(iter(events))
        fields = {item["path"]: item for item in report["fields"]}
        self.assertEqual(report["event_count"], 3)
        self.assertEqual(
            list(fields), ["/actor", "/actor/id", "/actor/ok", "/list", "/n"]
        )
        self.assertEqual(fields["/actor"]["types"], {"null": 1, "object": 2})
        self.assertEqual(fields["/actor/id"]["types"], {"integer": 1, "string": 1})
        self.assertEqual(fields["/actor/id"]["missing"], 1)
        self.assertEqual(fields["/actor/id"]["presence_rate"], 2 / 3)
        self.assertEqual(fields["/n"]["null_count"], 1)
        self.assertEqual(fields["/actor/ok"]["types"], {"boolean": 1})
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("not indexed", json.dumps(report))

    def test_json_pointer_escaping_prevents_path_collisions(self) -> None:
        report = profile_events([{"a/b": 1, "a": {"b": 2}, "~": 3, "": 4}])
        paths = [item["path"] for item in report["fields"]]
        self.assertEqual(paths, ["/", "/a", "/a/b", "/a~1b", "/~0"])

    def test_order_independent_aggregate_and_generator(self) -> None:
        events = [{"z": 1, "a": {"b": "x"}}, {"a": None}]
        self.assertEqual(profile_events(iter(events)), profile_events(reversed(events)))

    def test_empty_input(self) -> None:
        report = profile_events([], timestamp_field="/time")
        self.assertEqual(report["event_count"], 0)
        self.assertEqual(report["fields"], [])
        self.assertEqual(
            report["timestamp"],
            {
                "path": "/time",
                "valid": 0,
                "invalid": 0,
                "min_utc": None,
                "max_utc": None,
            },
        )

    def test_timestamp_range_uses_explicit_path_and_utc(self) -> None:
        report = profile_events(
            [
                {"meta": {"when": "2026-01-01T10:00:00+09:00"}},
                {"meta": {"when": "2026-01-01T02:00:00Z"}},
                {"meta": {"when": "2026-01-01T00:00:00"}},
                {"meta": {"when": "2026-01-01T00:00:00-00:00"}},
                {"meta": {"when": None}},
                {"meta": {"when": 42}},
                {},
            ],
            timestamp_field="/meta/when",
        )
        self.assertEqual(
            report["timestamp"],
            {
                "path": "/meta/when",
                "valid": 2,
                "invalid": 3,
                "min_utc": "2026-01-01T01:00:00.000000Z",
                "max_utc": "2026-01-01T02:00:00.000000Z",
            },
        )
        self.assertNotIn("2026-01-01T10:00:00+09:00", json.dumps(report))

    def test_timestamp_offset_boundaries_match_normalization(self) -> None:
        cases = {
            "2026-01-01T00:00:00+23:59": "2025-12-31T00:01:00.000000Z",
            "2026-01-01T00:00:00-23:59": "2026-01-01T23:59:00.000000Z",
            "2026-01-01T00:00:00+00:59": "2025-12-31T23:01:00.000000Z",
            "2026-01-01T00:00:00-00:59": "2026-01-01T00:59:00.000000Z",
            "2026-01-01T00:00:00.25Z": "2026-01-01T00:00:00.250000Z",
            "2026-01-01T00:00:00+01:60": None,
            "2026-01-01T00:00:00-01:60": None,
            "2026-01-01T00:00:00+00:99": None,
            "2026-01-01T00:00:00-00:99": None,
            "2026-01-01T00:00:00+24:00": None,
            "2026-01-01T00:00:00-24:00": None,
            "2026-01-01T00:00:00-00:00": None,
            "0001-01-01T00:00:00+00:59": None,
            "9999-12-31T23:59:59-00:59": None,
            "2026-01-01T23:59:60Z": None,
            "2026-01-01T00:00:00.1234567Z": None,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                timestamp = profile_events([{"time": value}], timestamp_field="/time")[
                    "timestamp"
                ]
                if expected is None:
                    with self.assertRaises(ValueError):
                        normalize_timestamp(value)
                    self.assertEqual(timestamp["valid"], 0)
                    self.assertEqual(timestamp["invalid"], 1)
                    self.assertIsNone(timestamp["min_utc"])
                    self.assertIsNone(timestamp["max_utc"])
                else:
                    self.assertEqual(normalize_timestamp(value), expected)
                    self.assertEqual(timestamp["valid"], 1)
                    self.assertEqual(timestamp["invalid"], 0)
                    self.assertEqual(timestamp["min_utc"], expected)
                    self.assertEqual(timestamp["max_utc"], expected)

    def test_timestamp_pointer_crosses_arrays_and_escaped_object_keys(self) -> None:
        path = "/a~1b/rows/0/~0at/0"
        events = [
            {"a/b": {"rows": [{"~at": ["2026-01-01T10:00:00+09:00"]}]}},
            {"a/b": {"rows": [{"~at": ["2026-01-01T02:00:00Z"]}]}},
            {"a/b": {"rows": [{"~at": ["secret invalid timestamp"]}]}},
            {"a/b": {"rows": [{"~at": [42]}]}},
            {"a/b": {"rows": [{"~at": [None]}]}},
            {"a/b": {"rows": [{"~at": []}]}},
            {"a/b": {"rows": []}},
            {},
        ]
        report = profile_events(events, timestamp_field=path)
        self.assertEqual(
            report["timestamp"],
            {
                "path": path,
                "valid": 2,
                "invalid": 2,
                "min_utc": "2026-01-01T01:00:00.000000Z",
                "max_utc": "2026-01-01T02:00:00.000000Z",
            },
        )
        self.assertEqual(
            [field["path"] for field in report["fields"]], ["/a~1b", "/a~1b/rows"]
        )
        self.assertNotIn("secret invalid timestamp", json.dumps(report))
        self.assertNotIn("2026-01-01T10:00:00+09:00", json.dumps(report))

    def test_timestamp_pointer_array_indices_and_object_numeric_keys(self) -> None:
        events = [
            {
                "rows": ["2026-01-01T01:00:00Z", "2026-01-01T02:00:00Z"],
                "keys": {
                    "0": "2026-01-01T03:00:00Z",
                    "01": "2026-01-01T04:00:00Z",
                    "-1": "2026-01-01T05:00:00Z",
                },
            }
        ]
        for path, expected in (
            ("/rows/0", "2026-01-01T01:00:00.000000Z"),
            ("/rows/01", None),
            ("/rows/-1", None),
            ("/rows/2", None),
            ("/keys/0", "2026-01-01T03:00:00.000000Z"),
            ("/keys/01", "2026-01-01T04:00:00.000000Z"),
            ("/keys/-1", "2026-01-01T05:00:00.000000Z"),
        ):
            with self.subTest(path=path):
                report = profile_events(events, timestamp_field=path)
                self.assertEqual(
                    report["timestamp"]["valid"], int(expected is not None)
                )
                self.assertEqual(report["timestamp"]["invalid"], 0)
                self.assertEqual(report["timestamp"]["min_utc"], expected)
                self.assertEqual(report["timestamp"]["max_utc"], expected)
                self.assertNotIn(
                    "/rows/0", [field["path"] for field in report["fields"]]
                )

    def test_array_pointer_keeps_array_node_budget(self) -> None:
        event = {"rows": [{"when": "2026-01-01T00:00:00Z"}]}
        with self.assertRaisesRegex(ProfileError, "node budget"):
            profile_events(
                [event],
                timestamp_field="/rows/0/when",
                limits=ProfileLimits(max_nodes=3),
            )

    def test_array_index_can_exceed_text_budget(self) -> None:
        report = profile_events(
            [{"a": [0] * 11}],
            timestamp_field="/a/10",
            limits=ProfileLimits(max_text_bytes=1),
        )
        self.assertEqual(
            report["timestamp"],
            {
                "path": "/a/10",
                "valid": 0,
                "invalid": 1,
                "min_utc": None,
                "max_utc": None,
            },
        )

    def test_timestamp_pointer_depth_boundary(self) -> None:
        event = {"a": {"b": 42}}
        for path, invalid in (("/a/b", 1), ("/a/b/extra", 0)):
            with self.subTest(path=path):
                report = profile_events(
                    [event], timestamp_field=path, limits=ProfileLimits(max_depth=2)
                )
                self.assertEqual(report["timestamp"]["path"], path)
                self.assertEqual(report["timestamp"]["valid"], 0)
                self.assertEqual(report["timestamp"]["invalid"], invalid)

    def test_timestamp_pointer_array_escaping_and_unicode_keys(self) -> None:
        event = {"数组": [{"~1": 42, "/": None, "时间": 24}]}
        for path, invalid in (
            ("/数组/0/~01", 1),
            ("/数组/0/~1", 0),
            ("/数组/0/时间", 1),
        ):
            with self.subTest(path=path):
                report = profile_events([event], timestamp_field=path)
                self.assertEqual(report["timestamp"]["invalid"], invalid)
                self.assertEqual(report["timestamp"]["valid"], 0)
                self.assertEqual(
                    [field["path"] for field in report["fields"]], ["/数组"]
                )

    def test_unreachable_overlong_pointer_preserves_path_and_escape_semantics(
        self,
    ) -> None:
        # The encoded segment is two characters but resolves to one key byte.
        escaped = profile_events(
            [{"~": 0}],
            timestamp_field="/~0",
            limits=ProfileLimits(max_text_bytes=1),
        )
        self.assertEqual(escaped["timestamp"]["invalid"], 1)
        for path in ("/~0~1", "/" + "~0" * 21):
            with self.subTest(path=path):
                report = profile_events(
                    [{"~": 0}],
                    timestamp_field=path,
                    limits=ProfileLimits(max_text_bytes=1),
                )
                self.assertEqual(
                    report["timestamp"],
                    {
                        "path": path,
                        "valid": 0,
                        "invalid": 0,
                        "min_utc": None,
                        "max_utc": None,
                    },
                )

    def test_long_pointer_does_not_materialize_all_segments(self) -> None:
        # Allocate before tracing: the budget measures extra work, not the
        # caller-owned pointer or its shared reference in the result.
        pointer = "/missing" + "/a" * 1_000_000
        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        try:
            for events in ([], [{}]):
                with self.subTest(event_count=len(events)):
                    baseline, _ = tracemalloc.get_traced_memory()
                    tracemalloc.reset_peak()
                    report = profile_events(events, timestamp_field=pointer)
                    _, peak = tracemalloc.get_traced_memory()
                    self.assertLess(peak - baseline, 4 * 1024 * 1024)
                    self.assertEqual(report["timestamp"]["path"], pointer)
                    self.assertEqual(report["timestamp"]["valid"], 0)
                    self.assertEqual(report["timestamp"]["invalid"], 0)
        finally:
            if not was_tracing:
                tracemalloc.stop()

    def test_no_timestamp_range_unless_explicitly_requested(self) -> None:
        report = profile_events([{"time": "2026-01-01T00:00:00Z"}])
        self.assertNotIn("timestamp", report)
        self.assertNotIn("2026-01-01", json.dumps(report))

    def test_invalid_pointer_is_rejected(self) -> None:
        for path in ("time", "/bad~2path", "/bad~"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                profile_events([], timestamp_field=path)

    def test_rejects_values_outside_json_data_model(self) -> None:
        for value in (
            float("nan"),
            float("inf"),
            float("-inf"),
            2**256,
            b"bytes",
            datetime.now(UTC),
        ):
            with self.subTest(value=repr(value)), self.assertRaises(ProfileError):
                profile_events([{"value": value}])
        with self.assertRaises(ProfileError):
            profile_events([{1: "invalid key"}])
        with self.assertRaises(ProfileError):
            profile_events([[1, 2]])

    def test_values_inside_arrays_are_validated_without_exposing_keys(self) -> None:
        with self.assertRaises(ProfileError):
            profile_events([{"entries": [{"nested": float("nan")}]}])
        report = profile_events([{"entries": [{"nested": "sensitive"}]}])
        self.assertEqual([field["path"] for field in report["fields"]], ["/entries"])

    def test_invalid_unicode_and_exception_does_not_contain_payload(self) -> None:
        with self.assertRaises(ProfileError) as caught:
            profile_events([{"key": "secret\ud800"}])
        self.assertNotIn("secret", str(caught.exception))


class ProfileBudgetTests(unittest.TestCase):
    def test_limits_must_be_positive_integers_with_safe_depth(self) -> None:
        for kwargs in (
            {"max_events": 0},
            {"max_fields": True},
            {"max_nodes": 1.5},
            {"max_depth": 65},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                ProfileLimits(**kwargs)

    def test_event_limit_fails_without_returning_partial_result(self) -> None:
        with self.assertRaisesRegex(ProfileError, "event budget"):
            profile_events([{}, {}], limits=ProfileLimits(max_events=1))

    def test_field_limit_counts_nested_paths(self) -> None:
        with self.assertRaisesRegex(ProfileError, "field budget"):
            profile_events([{"a": {"b": 1}}], limits=ProfileLimits(max_fields=1))

    def test_depth_limit_includes_array_contents(self) -> None:
        with self.assertRaisesRegex(ProfileError, "depth"):
            profile_events([{"a": [[1]]}], limits=ProfileLimits(max_depth=2))

    def test_node_budget_applies_to_nested_values(self) -> None:
        with self.assertRaisesRegex(ProfileError, "node budget"):
            profile_events([{"a": [1, 2, 3]}], limits=ProfileLimits(max_nodes=4))

    def test_path_budget_counts_escaped_utf8_bytes(self) -> None:
        with self.assertRaisesRegex(ProfileError, "field path budget"):
            profile_events([{"a/": {"é": 1}}], limits=ProfileLimits(max_path_bytes=6))
        result = profile_events(
            [{"a/": {"é": 1}}], limits=ProfileLimits(max_path_bytes=7)
        )
        self.assertEqual(result["fields"][1]["path"], "/a~1/é")

    def test_text_budget_counts_utf8_keys_and_array_values(self) -> None:
        with self.assertRaisesRegex(ProfileError, "text byte budget"):
            profile_events([{"字": ["é"]}], limits=ProfileLimits(max_text_bytes=4))
        report = profile_events([{"字": ["é"]}], limits=ProfileLimits(max_text_bytes=5))
        self.assertEqual(report["event_count"], 1)

    def test_recursive_objects_are_stopped_by_depth_budget(self) -> None:
        event = {}
        event["self"] = event
        with self.assertRaisesRegex(ProfileError, "depth"):
            profile_events([event], limits=ProfileLimits(max_depth=3))


if __name__ == "__main__":
    unittest.main()

"""Public behavior of the content-addressed artifact catalog."""

from concurrent.futures import ThreadPoolExecutor
import tempfile
from pathlib import Path
import unittest

from signaltrail.storage import ArtifactNotFound, InvalidArtifact, Storage

META = {"source_sha256": "a" * 64, "source_size": 32}


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "store.sqlite"
        self.store = Storage(self.path)
        self.addCleanup(self.store.close)

    def test_roundtrip_and_reopen(self):
        records = [(1, {"message": "hello", "n": 1}), (4, {"message": "世界"})]
        identity = self.store.store_raw(iter(records), META)
        header = self.store.verify(identity, "raw")
        self.assertEqual(header.record_count, 2)
        self.assertEqual(header.metadata, META)
        self.assertEqual(list(self.store.iterate(identity)), records)
        with Storage(self.path) as reopened:
            self.assertEqual(list(reopened.iterate(identity, "raw")), records)
            self.assertEqual(reopened.verify(identity), header)

    def test_replay_is_stable_across_key_and_metadata_order(self):
        one = self.store.store_raw([(1, {"b": 2, "a": 1})], META)
        two = self.store.store_raw([(1, {"a": 1, "b": 2})], dict(reversed(list(META.items()))))
        self.assertEqual(one, two)
        self.assertEqual(self.store.get(one).record_count, 1)

    def test_identity_covers_source_and_line_and_content(self):
        first = self.store.store_raw([(1, {"v": 2})], META)
        self.assertNotEqual(first, self.store.store_raw([(2, {"v": 2})], META))
        self.assertNotEqual(first, self.store.store_raw([(1, {"v": 3})], META))
        self.assertNotEqual(first, self.store.store_raw([(1, {"v": 2})], {**META, "source_size": 33}))

    def test_zero_rows_are_supported(self):
        identity = self.store.store_raw([], META)
        self.assertEqual(self.store.verify(identity).record_count, 0)
        self.assertEqual(list(self.store.iterate(identity)), [])

    def test_list_is_bounded_and_sorted_by_identity(self):
        ids = [self.store.store_raw([(1, {"n": i})], META) for i in range(4)]
        self.assertEqual([a.id for a in self.store.list_artifacts(limit=2)], sorted(ids)[:2])
        self.assertEqual([a.id for a in self.store.list_artifacts(limit=2, offset=2)], sorted(ids)[2:])
        self.assertEqual(self.store.list_artifacts(offset=4), [])
        for kwargs in ({"limit": 0}, {"limit": 1001}, {"offset": -1}, {"limit": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArtifact):
                self.store.list_artifacts(**kwargs)

    def test_child_is_linked_and_expected_kind_is_checked(self):
        raw = self.store.store_raw([(1, {"text": "a"})], META)
        child = self.store.store("normalized", raw, {"rule": "v1"}, [(1, {"text": "A"})])
        self.assertEqual(self.store.verify(child, "normalized").parent_id, raw)
        with self.assertRaises(InvalidArtifact):
            self.store.get(child, "raw")
        with self.assertRaises(ArtifactNotFound):
            self.store.store("normalized", "b" * 64, {}, [])

    def test_concurrent_identical_writes_publish_one_artifact(self):
        def write(_):
            with Storage(self.path) as other:
                return other.store_raw([(1, {"message": "same"})], META)
        with ThreadPoolExecutor(max_workers=4) as pool:
            ids = list(pool.map(write, range(4)))
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(self.store.verify(ids[0]).record_count, 1)

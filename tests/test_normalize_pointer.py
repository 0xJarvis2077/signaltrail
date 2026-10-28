import unittest

from signaltrail.normalize.pointer import (
    MissingPointer,
    pointer_tokens,
    resolve_pointer,
)


class PointerTests(unittest.TestCase):
    def test_root_and_escaped_object_keys(self):
        event = {"a/b": {"~": 1}, "": "empty", "~1": "literal"}
        self.assertIs(resolve_pointer(event, ""), event)
        self.assertEqual(resolve_pointer(event, "/a~1b/~0"), 1)
        self.assertEqual(resolve_pointer(event, "/"), "empty")
        self.assertEqual(resolve_pointer(event, "/~01"), "literal")

    def test_arrays_canonical_indexes_and_nested_null(self):
        event = {"items": [{"id": None}, {"id": "001"}]}
        self.assertIsNone(resolve_pointer(event, "/items/0/id"))
        self.assertEqual(resolve_pointer(event, "/items/1/id"), "001")
        for pointer in (
            "/items/2",
            "/items/-1",
            "/items/-",
            "/items/01",
            "/items/+0",
            "/items/١",
            "/items/99999999999999999999999999",
            "/items/0/id/x",
            "/missing",
            "/items/name",
        ):
            with self.subTest(pointer=pointer), self.assertRaises(MissingPointer):
                resolve_pointer(event, pointer)

    def test_invalid_pointer_syntax_and_unicode(self):
        for pointer in ("a", "/~", "/~2", "/x~01~3", 1, "/\ud800"):
            with self.subTest(pointer=pointer), self.assertRaises(ValueError):
                pointer_tokens(pointer)

    def test_pointer_size_and_depth_are_bounded(self):
        for pointer in ("/" + "a" * 257, "/" + "é" * 129, "/x" * 33, "/" + "x" * 1024):
            with self.subTest(pointer=pointer), self.assertRaises(ValueError):
                pointer_tokens(pointer)
        self.assertEqual(pointer_tokens("/" + "a" * 256), ("a" * 256,))
        self.assertEqual(len(pointer_tokens("/x" * 32)), 32)


if __name__ == "__main__":
    unittest.main()

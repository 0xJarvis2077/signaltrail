"""Configuration input is bounded and rejects ambiguous JSON."""

from pathlib import Path
import tempfile
import unittest

from signaltrail.configio import load_config


class ConfigIoTests(unittest.TestCase):
    def test_valid_object_and_size_boundary(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_bytes(b'{"x":1}')
            self.assertEqual(load_config(path, max_bytes=7), {"x": 1})
            with self.assertRaisesRegex(ValueError, "byte limit"):
                load_config(path, max_bytes=6)

    def test_ambiguous_and_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for source in (b'{"x":{"a":1,"a":2}}', b'{"x":NaN}', b'[]', b'\xff', b'{'):
                with self.subTest(source=source):
                    path.write_bytes(source)
                    with self.assertRaises(ValueError):
                        load_config(path)


if __name__ == "__main__":
    unittest.main()

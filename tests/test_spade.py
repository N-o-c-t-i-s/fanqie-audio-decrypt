import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fqdecrypt import derive_spade_key  # noqa: E402

# Test vector from fqapp's Rust unit tests.
VECTOR_SPADE_A = "l7wZ+1azG8pUsS7NVIcYzWKCGvlWhCrVV5sa1lWsK+NnqC+2tg=="
VECTOR_KEY_HEX = "61826b7eceb342a9ad4fd9d7556be625"


class SpadeDerivationTest(unittest.TestCase):
    def test_known_vector(self):
        self.assertEqual(derive_spade_key(VECTOR_SPADE_A).hex(), VECTOR_KEY_HEX)

    def test_empty_input(self):
        self.assertEqual(derive_spade_key(""), b"")

    def test_garbage_input(self):
        self.assertEqual(derive_spade_key("!!!"), b"")
        self.assertEqual(derive_spade_key("AAAA"), b"")


if __name__ == "__main__":
    unittest.main()

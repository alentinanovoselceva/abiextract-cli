"""Known-answer vectors for the Keccak-256 and selector code paths."""

import unittest

from abiextract.abi import keccak256


class KeccakVectorTest(unittest.TestCase):
    def test_empty_input(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_ascii_input(self):
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_input_longer_than_rate(self):
        long_digest = keccak256(b"a" * 200).hex()
        self.assertEqual(len(long_digest), 64)
        self.assertNotEqual(long_digest, keccak256(b"a" * 199).hex())

    def test_transfer_from_selector(self):
        digest = keccak256(b"transferFrom(address,address,uint256)").hex()
        self.assertEqual(digest[:8], "23b872dd")


if __name__ == "__main__":
    unittest.main()

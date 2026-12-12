import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from crypto_utils import xor_token, rc4

class CryptoTests(unittest.TestCase):
    def test_xor_recovery_synthetic(self):
        env = b'AB'
        table = bytes(range(23))
        expected = bytes(env[i % 2] ^ table[i] for i in range(23))
        self.assertEqual(xor_token(env, table), expected)

    def test_xor_bad_length(self):
        with self.assertRaises(ValueError):
            xor_token(b'', bytes(23))

    def test_rc4_known_vector(self):
        # Standard historical test vector, not challenge key material.
        self.assertEqual(rc4(b'Plaintext', b'Key').hex(), 'bbf316e8d940af0ad3')

    def test_rc4_involution(self):
        original = b'Forensics training'
        self.assertEqual(rc4(rc4(original, b'toy-key'), b'toy-key'), original)

if __name__ == '__main__':
    unittest.main()

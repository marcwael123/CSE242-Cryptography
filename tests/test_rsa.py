"""C5 validation. Reference cryptography is confined to the test suite."""

import hashlib
import random
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa as reference_rsa

from cse242crypto import rsa


class RSAValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reference = reference_rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = cls.reference.private_numbers()
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        # C1 and C4 are independently owned. Substitute their contracted operations.
        stack.enter_context(patch.object(rsa.numtheory, "modexp", pow))
        stack.enter_context(patch.object(rsa.numtheory, "modinv", lambda a, n: pow(a, -1, n)))
        stack.enter_context(patch.object(rsa, "sha256", lambda data: hashlib.sha256(data).digest()))
        # First candidate repeats p, so key generation must retry.
        candidates = [numbers.p, numbers.p, numbers.p, numbers.q]
        with patch.object(rsa.numtheory, "gen_prime", side_effect=candidates) as primes:
            cls.public, cls.private = rsa.generate_keypair()
            assert [call.args for call in primes.call_args_list] == [(1024,)] * 4

    def test_key_and_crt_boundaries(self):
        self.assertEqual(self.public.n.bit_length(), 2048)
        self.assertEqual(self.public.e, 65537)
        self.assertEqual(self.public.n, self.reference.public_key().public_numbers().n)
        for m in (0, 1, self.private.p, self.private.q, self.public.n - 1):
            self.assertEqual(rsa.decrypt(rsa.encrypt(m, self.public), self.private), m)
        for bad in (-1, self.public.n, 1.5, True):
            with self.assertRaises(ValueError):
                rsa.encrypt(bad, self.public)
            with self.assertRaises(ValueError):
                rsa.decrypt(bad, self.private)
        for bits, e in ((0, 3), (2048, 1), (2048, 4), (512, 1 << 512)):
            with self.assertRaises(ValueError):
                rsa.generate_keypair(bits, e)

    def test_random_reference_and_roundtrips(self):
        rng = random.Random(242)
        for _ in range(1000):
            m = rng.randrange(self.public.n)
            ciphertext = pow(m, self.public.e, self.public.n)
            self.assertEqual(rsa.encrypt(m, self.public), ciphertext)
            self.assertEqual(rsa.decrypt(ciphertext, self.private), m)
            message = rng.randbytes(rng.randrange(1001))
            signature = rsa.sign(message, self.private)
            self.reference.public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())

    def test_reference_signatures_and_malformed_inputs(self):
        for message in (b"", b"abc", bytes(range(256))):
            expected = self.reference.sign(message, padding.PKCS1v15(), hashes.SHA256())
            self.assertEqual(rsa.sign(message, self.private), expected)
            self.assertTrue(rsa.verify(message, expected, self.public))
            self.assertFalse(rsa.verify(message + b"!", expected, self.public))
            width = len(expected)
            invalid = [expected[:-1], b"\0" + expected, bytes(width),
                       self.public.n.to_bytes(width, "big")]
            # Change a padding octet while preserving the correct message digest.
            block = bytearray(pow(int.from_bytes(expected, "big"), self.public.e,
                                  self.public.n).to_bytes(width, "big"))
            block[4] = 0xfe
            invalid.append(pow(int.from_bytes(block, "big"), self.private.d,
                               self.public.n).to_bytes(width, "big"))
            for signature in invalid:
                self.assertFalse(rsa.verify(message, signature, self.public))


class ProjectIntegration(unittest.TestCase):
    def test_real_dependencies(self):
        # Only the original skeleton dependencies may leave this test pending.
        try:
            rsa.numtheory.modexp(2, 3, 5)
            rsa.sha256(b"")
            public, private = rsa.generate_keypair()
        except NotImplementedError as exc:
            self.skipTest(f"Project dependency still has a scaffold implementation: {exc}")
        self.assertEqual(rsa.decrypt(rsa.encrypt(42, public), private), 42)
        self.assertTrue(rsa.verify(b"C5", rsa.sign(b"C5", private), public))

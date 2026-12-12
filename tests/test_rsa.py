"""C5 validation. Reference cryptography is confined to the test suite."""

import hashlib
import random
import unittest
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa as reference_rsa

import pytest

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
            error = ValueError if type(bad) is int else TypeError
            with self.assertRaises(error):
                rsa.encrypt(bad, self.public)
            with self.assertRaises(error):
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


def test_nist_signature_verification_vector():
    fixture = Path(__file__).with_name("vectors") / "rsa_pkcs1v15_sha256_nist.rsp"
    fields = dict(line.split(" = ", 1) for line in fixture.read_text(encoding="ascii").splitlines()
                  if line and not line.startswith("#"))
    public = rsa.PublicKey(int(fields["n"], 16), int(fields["e"], 16))
    message = bytes.fromhex(fields["Msg"])
    signature = bytes.fromhex(fields["S"])
    assert fields["Result"] == "P"
    assert rsa.verify(message, signature, public)
    assert not rsa.verify(message + b"!", signature, public)


def test_key_generation_retries_on_wrong_modulus_width_and_noninvertible_exponent():
    numbers = reference_rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
    short_product_factor = 1 << 1023
    candidates = [short_product_factor, short_product_factor + 1, numbers.p, numbers.q,
                  numbers.p, numbers.q]
    real_modinv = rsa.numtheory.modinv

    with patch.object(rsa.numtheory, "gen_prime", side_effect=candidates) as generate:
        with patch.object(rsa.numtheory, "modinv", side_effect=[
            ValueError("no inverse"), numbers.d, real_modinv(numbers.q, numbers.p)
        ]) as inverse:
            public, private = rsa.generate_keypair()

    assert public.n.bit_length() == 2048
    assert private.p == numbers.p and private.q == numbers.q
    assert [call.args for call in generate.call_args_list] == [(1024,)] * 6
    totient = (numbers.p - 1) * (numbers.q - 1)
    assert [call.args for call in inverse.call_args_list] == [
        (65537, totient), (65537, totient), (numbers.q, numbers.p)
    ]


@pytest.mark.parametrize("invalid", [3.0, True])
def test_key_parameters_reject_non_integers(invalid):
    public = rsa.PublicKey(3233, 17)
    private = rsa.PrivateKey(3233, 2753, 61, 53, 53, 49, 38)
    for key, fields in [(public, ("n", "e")), (private, ("n", "d", "p", "q", "dp", "dq", "q_inv"))]:
        for field in fields:
            with pytest.raises(TypeError, match=f"{field} must be an integer"):
                replace(key, **{field: invalid})
    with pytest.raises(TypeError, match="bits must be an integer"):
        rsa.generate_keypair(bits=invalid)
    with pytest.raises(TypeError, match="e must be an integer"):
        rsa.generate_keypair(e=invalid)


@pytest.mark.parametrize(("n", "e"), [(0, 3), (14, 3), (16, 3), (17, 3), (3233, 0), (3233, 4), (3233, 3233)])
def test_invalid_public_keys(n, e):
    with pytest.raises(ValueError):
        rsa.PublicKey(n, e)


def test_invalid_private_keys():
    private = rsa.PrivateKey(3233, 2753, 61, 53, 53, 49, 38)
    for fields in ({"n": 3235}, {"d": 1}, {"d": 60}, {"p": 0}, {"q": 61},
                   {"dp": 0}, {"dq": 48}, {"q_inv": 0}, {"q_inv": 39}):
        with pytest.raises(ValueError):
            replace(private, **fields)
    with pytest.raises(ValueError, match="probable primes"):
        rsa.PrivateKey(45, 3, 9, 5, 3, 3, 2)


def test_operations_reject_wrong_key_type():
    public = rsa.PublicKey(3233, 17)
    private = rsa.PrivateKey(3233, 2753, 61, 53, 53, 49, 38)
    for operation, args in [(rsa.encrypt, (2, private)), (rsa.decrypt, (2, public)),
                            (rsa.sign, (b"x", public)), (rsa.verify, (b"x", b"", private))]:
        with pytest.raises(TypeError):
            operation(*args)


class ProjectIntegration(unittest.TestCase):
    def test_real_dependencies(self):
        public, private = rsa.generate_keypair()
        self.assertEqual(public.n.bit_length(), 2048)
        with patch.object(rsa.numtheory, "is_probable_prime", side_effect=AssertionError(
            "RSA operations must reuse the validated key"
        )):
            self.assertEqual(rsa.decrypt(rsa.encrypt(42, public), private), 42)
            signature = rsa.sign(b"C5", private)
            self.assertTrue(rsa.verify(b"C5", signature, public))
            reference = reference_rsa.RSAPublicNumbers(public.e, public.n).public_key()
            reference.verify(signature, b"C5", padding.PKCS1v15(), hashes.SHA256())

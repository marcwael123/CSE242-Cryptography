"""Tests for sha256.py and mac.py.
hashlib/hmac are used here ONLY as a reference (allowed in tests, not in the library)."""
import hashlib
import hmac as ref_hmac
import os

import pytest

from cse242crypto.sha256 import sha256, _H0, _K
from cse242crypto.mac import hmac_sha256


# ----------------------- V1: official test vectors -----------------------
# SHA-256: NIST FIPS 180-4 examples
SHA_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]


@pytest.mark.parametrize("msg,expected", SHA_VECTORS)
def test_sha256_nist_vectors(msg, expected):
    assert sha256(msg).hex() == expected


def test_sha256_million_a():
    assert sha256(b"a" * 1_000_000).hex() == (
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")


def test_constants_match_standard():
    assert _H0[0] == 0x6A09E667 and _H0[7] == 0x5BE0CD19
    assert _K[0] == 0x428A2F98 and _K[63] == 0xC67178F2


# HMAC-SHA256: RFC 4231 test cases 1,2,3,4,6,7
HMAC_VECTORS = [
    (b"\x0b" * 20, b"Hi There",
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (b"Jefe", b"what do ya want for nothing?",
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    (b"\xaa" * 20, b"\xdd" * 50,
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    (bytes(range(1, 26)), b"\xcd" * 50,
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    (b"\xaa" * 131,
     b"This is a test using a larger than block-size key and a larger than "
     b"block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
]


@pytest.mark.parametrize("key,msg,expected", HMAC_VECTORS)
def test_hmac_rfc4231(key, msg, expected):
    assert hmac_sha256(key, msg).hex() == expected


# ----------------------- V2: random cross-check (1000 inputs) -----------------------
def test_sha256_random_vs_hashlib():
    for _ in range(1000):
        data = os.urandom(int.from_bytes(os.urandom(2), "big") % 1001)
        assert sha256(data) == hashlib.sha256(data).digest()


def test_hmac_random_vs_reference():
    for _ in range(1000):
        key = os.urandom(int.from_bytes(os.urandom(1), "big") % 200)
        msg = os.urandom(int.from_bytes(os.urandom(2), "big") % 1001)
        assert hmac_sha256(key, msg) == ref_hmac.new(key, msg, hashlib.sha256).digest()


# ----------------------- V4: edge cases -----------------------
@pytest.mark.parametrize("n", [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128])
def test_sha256_padding_boundaries(n):
    data = bytes(range(256)) * 1 if n == 0 else (b"\xa5" * n)
    data = data[:n]
    assert sha256(data) == hashlib.sha256(data).digest()


def test_hmac_edge_keys_and_messages():
    for key in (b"", b"k", b"k" * 63, b"k" * 64, b"k" * 65):
        for msg in (b"", b"m", b"m" * 64):
            assert hmac_sha256(key, msg) == ref_hmac.new(key, msg, hashlib.sha256).digest()


def test_output_sizes():
    assert len(sha256(b"x")) == 32
    assert len(hmac_sha256(b"k", b"x")) == 32

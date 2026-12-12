"""Validate HMAC-SHA256 against RFC 4231 and the standard library."""

import hashlib
import hmac as ref_hmac
import os

import pytest

from cse242crypto.mac import hmac_sha256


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


def test_hmac_random_vs_reference():
    for _ in range(1000):
        key = os.urandom(int.from_bytes(os.urandom(1), "big") % 200)
        msg = os.urandom(int.from_bytes(os.urandom(2), "big") % 1001)
        assert hmac_sha256(key, msg) == ref_hmac.new(key, msg, hashlib.sha256).digest()


def test_hmac_edge_keys_and_messages():
    for key in (b"", b"k", b"k" * 63, b"k" * 64, b"k" * 65):
        for msg in (b"", b"m", b"m" * 64):
            assert hmac_sha256(key, msg) == ref_hmac.new(key, msg, hashlib.sha256).digest()


def test_hmac_output_size():
    assert len(hmac_sha256(b"k", b"x")) == 32


@pytest.mark.parametrize("value", [0, 3, -1, True])
def test_hmac_rejects_integer_inputs(value):
    with pytest.raises(TypeError, match="key must be bytes-like"):
        hmac_sha256(value, b"message")
    with pytest.raises(TypeError, match="message must be bytes-like"):
        hmac_sha256(b"key", value)

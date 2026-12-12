"""Validate SHA-256 against published vectors and hashlib."""

import hashlib
import os

import pytest

from cse242crypto.sha256 import _H0, _K, sha256


# Empty message: NIST CAVP byte vectors, SHA256ShortMsg.rsp, Len = 0.
# The next two fixtures match SHA-256 cases 1 and 2 in RFC 6234 section 8.5.
SHA_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]


@pytest.mark.parametrize("msg,expected", SHA_VECTORS)
def test_sha256_known_answers(msg, expected):
    assert sha256(msg).hex() == expected


def test_sha256_million_a():
    # RFC 6234 section 8.5, SHA-256 case 3.
    assert sha256(b"a" * 1_000_000).hex() == (
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")


def test_constants_match_standard():
    assert _H0[0] == 0x6A09E667 and _H0[7] == 0x5BE0CD19
    assert _K[0] == 0x428A2F98 and _K[63] == 0xC67178F2


def test_sha256_random_vs_hashlib():
    for _ in range(1000):
        data = os.urandom(int.from_bytes(os.urandom(2), "big") % 1001)
        assert sha256(data) == hashlib.sha256(data).digest()


@pytest.mark.parametrize("n", [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128])
def test_sha256_padding_boundaries(n):
    data = bytes(range(256)) * 1 if n == 0 else (b"\xa5" * n)
    data = data[:n]
    assert sha256(data) == hashlib.sha256(data).digest()


def test_sha256_output_size():
    assert len(sha256(b"x")) == 32


@pytest.mark.parametrize("value", [0, 3, -1, True])
def test_sha256_rejects_integer_inputs(value):
    with pytest.raises(TypeError, match="data must be bytes-like"):
        sha256(value)

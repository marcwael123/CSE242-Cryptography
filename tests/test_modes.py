"""Validate padding, CBC and CTR against standards and PyCryptodome."""

import random

import pytest
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad as reference_pad

from cse242crypto.aes import expand_key
from cse242crypto.modes import (
    _ctr_with_round_keys,
    cbc_decrypt,
    cbc_encrypt,
    ctr_crypt,
    pkcs7_pad,
    pkcs7_unpad,
)


@pytest.mark.parametrize(("plain", "padded"), [
    (b"", bytes([16]) * 16),
    (b"abc", b"abc" + bytes([13]) * 13),
    (bytes(16), bytes(16) + bytes([16]) * 16),
    (bytes(15), bytes(15) + bytes([1])),
])
def test_pkcs7_round_trip(plain, padded):
    assert pkcs7_pad(plain) == padded
    assert pkcs7_unpad(padded) == plain


@pytest.mark.parametrize("block", [1, 8, 255])
def test_pkcs7_custom_block_sizes(block):
    plain = b"abc"
    assert pkcs7_unpad(pkcs7_pad(plain, block), block) == plain


@pytest.mark.parametrize("bad", [b"", b"short", bytes(16), bytes(15) + bytes([17]),
                                 bytes(15) + bytes([2])])
def test_pkcs7_rejects_malformed_padding(bad):
    with pytest.raises(ValueError):
        pkcs7_unpad(bad)


@pytest.mark.parametrize("operation", [pkcs7_pad, pkcs7_unpad])
def test_pkcs7_validates_input(operation):
    with pytest.raises(TypeError):
        operation(bytearray())
    for invalid in (True, 16.0):
        with pytest.raises(TypeError):
            operation(b"", invalid)
    for invalid in (0, -1, 256):
        with pytest.raises(ValueError):
            operation(b"", invalid)


# NIST SP 800-38A Appendix F.2.1 and F.2.2.
_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
_CBC_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_PLAIN = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
_CBC_CIPHER = bytes.fromhex(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e22229516"
    "3ff1caa1681fac09120eca307586e1a7"
)


def test_nist_cbc_vector_with_separate_padding_block():
    # Compute only the additional padding block using the final published block as IV.
    padding_cipher = AES.new(_KEY, AES.MODE_CBC, iv=_CBC_CIPHER[-16:]).encrypt(
        bytes([16]) * 16
    )
    expected = _CBC_CIPHER + padding_cipher
    assert cbc_encrypt(_KEY, _CBC_IV, _PLAIN) == expected
    assert cbc_decrypt(_KEY, _CBC_IV, expected) == _PLAIN


def test_cbc_reference_and_round_trips_all_lengths():
    rng = random.Random(243)
    for length in range(1001):
        key, iv, plain = rng.randbytes(16), rng.randbytes(16), rng.randbytes(length)
        padded = reference_pad(plain, 16)
        assert pkcs7_pad(plain) == padded
        assert pkcs7_unpad(padded) == plain
        expected = AES.new(key, AES.MODE_CBC, iv=iv).encrypt(padded)
        assert cbc_encrypt(key, iv, plain) == expected, length
        assert cbc_decrypt(key, iv, expected) == plain, length


@pytest.mark.parametrize("operation", [cbc_encrypt, cbc_decrypt])
def test_cbc_validates_key_iv_and_message(operation):
    with pytest.raises(ValueError):
        operation(bytes(15), bytes(16), bytes(16))
    with pytest.raises(ValueError):
        operation(bytes(16), bytes(15), bytes(16))
    for args in [(bytearray(16), bytes(16), bytes(16)),
                 (bytes(16), bytearray(16), bytes(16)),
                 (bytes(16), bytes(16), bytearray(16))]:
        with pytest.raises(TypeError):
            operation(*args)


@pytest.mark.parametrize("cipher", [b"", bytes(15), bytes(17)])
def test_cbc_rejects_incomplete_ciphertext(cipher):
    with pytest.raises(ValueError):
        cbc_decrypt(_KEY, _CBC_IV, cipher)


def test_cbc_rejects_invalid_padding():
    cipher = AES.new(_KEY, AES.MODE_CBC, iv=_CBC_IV).encrypt(bytes(16))
    with pytest.raises(ValueError, match="invalid PKCS#7"):
        cbc_decrypt(_KEY, _CBC_IV, cipher)


# NIST SP 800-38A Appendix F.5.1 and F.5.2. The example starts at
# 0xf8f9fafbfcfdfeff, so it exercises the shared CTR core directly.
_CTR_INITIAL_BLOCK = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
_CTR_CIPHER = bytes.fromhex(
    "874d6191b620e3261bef6864990db6ce"
    "9806f66b7970fdff8617187bb9fffdff"
    "5ae4df3edbd5d35e5b4f09020db03eab"
    "1e031dda2fbe03d1792170a0f3009cee"
)


def test_nist_ctr_vector():
    nonce = _CTR_INITIAL_BLOCK[:8]
    counter = int.from_bytes(_CTR_INITIAL_BLOCK[8:], "big")
    keys = expand_key(_KEY)
    assert _ctr_with_round_keys(keys, nonce, _PLAIN, counter) == _CTR_CIPHER
    assert _ctr_with_round_keys(keys, nonce, _CTR_CIPHER, counter) == _PLAIN
    assert _ctr_with_round_keys(keys, nonce, _PLAIN[:23], counter) == _CTR_CIPHER[:23]


def test_ctr_reference_and_round_trips_all_lengths():
    rng = random.Random(244)
    for length in range(1001):
        key, nonce, plain = rng.randbytes(16), rng.randbytes(8), rng.randbytes(length)
        expected = AES.new(key, AES.MODE_CTR, nonce=nonce, initial_value=0).encrypt(plain)
        ciphertext = ctr_crypt(key, nonce, plain)
        assert len(ciphertext) == length
        assert ciphertext == expected, length
        assert ctr_crypt(key, nonce, ciphertext) == plain, length


def test_ctr_refuses_wraparound():
    nonce = bytes(8)
    last_counter = (1 << 64) - 1
    keys = expand_key(_KEY)
    expected = AES.new(_KEY, AES.MODE_CTR, nonce=nonce, initial_value=last_counter)
    assert _ctr_with_round_keys(keys, nonce, bytes(16), last_counter) == expected.encrypt(bytes(16))
    with pytest.raises(OverflowError):
        _ctr_with_round_keys(keys, nonce, bytes(17), last_counter)


def test_ctr_validates_key_nonce_and_data_on_empty_input():
    with pytest.raises(ValueError):
        ctr_crypt(bytes(15), bytes(8), b"")
    for nonce_length in (0, 7, 9):
        with pytest.raises(ValueError):
            ctr_crypt(_KEY, bytes(nonce_length), b"")
    for args in [(bytearray(16), bytes(8), b""),
                 (_KEY, bytearray(8), b""),
                 (_KEY, bytes(8), bytearray())]:
        with pytest.raises(TypeError):
            ctr_crypt(*args)

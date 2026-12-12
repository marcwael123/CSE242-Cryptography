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


# ============================================================
# PKCS#7 PADDING TESTS
# ============================================================

# V3 + V4: Verify padding and unpadding for different message lengths.
@pytest.mark.parametrize(("plain", "padded"), [
    (b"", bytes([16]) * 16),                    # V4: Empty message
    (b"abc", b"abc" + bytes([13]) * 13),        # Normal message
    (bytes(16), bytes(16) + bytes([16]) * 16),  # V4: Exactly one block
    (bytes(15), bytes(15) + bytes([1])),        # V4: One byte missing
])
def test_pkcs7_round_trip(plain, padded):
    assert pkcs7_pad(plain) == padded
    assert pkcs7_unpad(padded) == plain         # V3: Recover original data


# V3 + V4: Test different valid block sizes.
@pytest.mark.parametrize("block", [1, 8, 255])
def test_pkcs7_custom_block_sizes(block):
    plain = b"abc"
    assert pkcs7_unpad(pkcs7_pad(plain, block), block) == plain


# V4: Invalid padding must raise ValueError.
@pytest.mark.parametrize("bad", [
    b"",                         # Empty input
    b"short",                    # Incomplete block
    bytes(16),                   # Padding count is zero
    bytes(15) + bytes([17]),     # Padding count exceeds block size
    bytes(15) + bytes([2])       # Padding bytes do not match
])
def test_pkcs7_rejects_malformed_padding(bad):
    with pytest.raises(ValueError):
        pkcs7_unpad(bad)


# V4: Reject invalid input types and block sizes.
@pytest.mark.parametrize("operation", [pkcs7_pad, pkcs7_unpad])
def test_pkcs7_validates_input(operation):

    # Invalid data type.
    with pytest.raises(TypeError):
        operation(bytearray())

    # Invalid block size types.
    for invalid in (True, 16.0):
        with pytest.raises(TypeError):
            operation(b"", invalid)

    # Invalid block size values.
    for invalid in (0, -1, 256):
        with pytest.raises(ValueError):
            operation(b"", invalid)


# ============================================================
# CBC TESTS
# ============================================================

# V1: Official NIST SP 800-38A Appendix F.2.1 and F.2.2.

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


# V1: Verify CBC encryption and decryption against official vectors.
def test_nist_cbc_vector_with_separate_padding_block():

    # The official vector does not include PKCS#7 padding.
    # Our CBC implementation always adds padding.
    # Calculate only the additional padding block using PyCryptodome.
    padding_cipher = AES.new(
        _KEY, AES.MODE_CBC, iv=_CBC_CIPHER[-16:]
    ).encrypt(bytes([16]) * 16)

    # Preserve the official ciphertext and append the padding block.
    expected = _CBC_CIPHER + padding_cipher

    # V1: Compare our encryption with the expected ciphertext.
    assert cbc_encrypt(_KEY, _CBC_IV, _PLAIN) == expected

    # V1: Verify decryption recovers the official plaintext.
    assert cbc_decrypt(_KEY, _CBC_IV, expected) == _PLAIN


# V2 + V3 + V4: Test CBC for every message length from 0 to 1000 bytes.
def test_cbc_reference_and_round_trips_all_lengths():

    # Fixed seed makes the random tests reproducible.
    rng = random.Random(243)

    # Test 1001 different message lengths.
    for length in range(1001):

        # Generate random key, IV and plaintext.
        key, iv, plain = (
            rng.randbytes(16),
            rng.randbytes(16),
            rng.randbytes(length)
        )

        # Generate reference padding using PyCryptodome.
        padded = reference_pad(plain, 16)

        # V2: Compare our padding with reference padding.
        assert pkcs7_pad(plain) == padded

        # V2: Verify our unpadding recovers the original plaintext.
        assert pkcs7_unpad(padded) == plain

        # Generate reference CBC ciphertext using PyCryptodome.
        expected = AES.new(
            key, AES.MODE_CBC, iv=iv
        ).encrypt(padded)

        # V2: Compare our encryption with PyCryptodome.
        assert cbc_encrypt(key, iv, plain) == expected, length

        # V2 + V3: Verify decryption recovers the original plaintext.
        # Our ciphertext was already proven equal to expected.
        assert cbc_decrypt(key, iv, expected) == plain, length

        # V4 is also covered by testing lengths 0, 15, 16, 17, etc.


# V4: Reject invalid key lengths, IV lengths and data types.
@pytest.mark.parametrize("operation", [cbc_encrypt, cbc_decrypt])
def test_cbc_validates_key_iv_and_message(operation):

    # Invalid key length: AES-128 requires 16 bytes.
    with pytest.raises(ValueError):
        operation(bytes(15), bytes(16), bytes(16))

    # Invalid IV length: CBC requires a 16-byte IV.
    with pytest.raises(ValueError):
        operation(bytes(16), bytes(15), bytes(16))

    # Invalid data types.
    for args in [
        (bytearray(16), bytes(16), bytes(16)),
        (bytes(16), bytearray(16), bytes(16)),
        (bytes(16), bytes(16), bytearray(16))
    ]:
        with pytest.raises(TypeError):
            operation(*args)


# V4: Reject empty or incomplete ciphertext blocks.
@pytest.mark.parametrize("cipher", [b"", bytes(15), bytes(17)])
def test_cbc_rejects_incomplete_ciphertext(cipher):
    with pytest.raises(ValueError):
        cbc_decrypt(_KEY, _CBC_IV, cipher)


# V4: Reject ciphertext containing invalid PKCS#7 padding.
def test_cbc_rejects_invalid_padding():

    # Create ciphertext that decrypts into 16 zero bytes.
    # Zero is not a valid PKCS#7 padding count.
    cipher = AES.new(
        _KEY, AES.MODE_CBC, iv=_CBC_IV
    ).encrypt(bytes(16))

    # Verify that invalid padding raises the expected error.
    with pytest.raises(ValueError, match="invalid PKCS#7"):
        cbc_decrypt(_KEY, _CBC_IV, cipher)


# ============================================================
# CTR TESTS
# ============================================================

# V1: Official NIST SP 800-38A Appendix F.5.1 and F.5.2.
# The official example starts with a nonzero counter.
# Therefore, we test the shared CTR core directly.

_CTR_INITIAL_BLOCK = bytes.fromhex(
    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
)

_CTR_CIPHER = bytes.fromhex(
    "874d6191b620e3261bef6864990db6ce"
    "9806f66b7970fdff8617187bb9fffdff"
    "5ae4df3edbd5d35e5b4f09020db03eab"
    "1e031dda2fbe03d1792170a0f3009cee"
)


# V1: Verify CTR encryption and decryption against official vectors.
def test_nist_ctr_vector():

    # Extract the first 8 bytes as the nonce.
    nonce = _CTR_INITIAL_BLOCK[:8]

    # Extract the remaining 8 bytes as the initial counter.
    counter = int.from_bytes(_CTR_INITIAL_BLOCK[8:], "big")

    # Generate the 11 AES round keys.
    keys = expand_key(_KEY)

    # V1: Compare encryption with the official ciphertext.
    assert _ctr_with_round_keys(
        keys, nonce, _PLAIN, counter
    ) == _CTR_CIPHER

    # V1: Compare decryption with the official plaintext.
    assert _ctr_with_round_keys(
        keys, nonce, _CTR_CIPHER, counter
    ) == _PLAIN

    # V1 + V4: Check partial-block processing using the vector prefix.
    assert _ctr_with_round_keys(
        keys, nonce, _PLAIN[:23], counter
    ) == _CTR_CIPHER[:23]


# V2 + V3 + V4: Test CTR for every message length from 0 to 1000 bytes.
def test_ctr_reference_and_round_trips_all_lengths():

    # Fixed seed makes the random tests reproducible.
    rng = random.Random(244)

    # Test 1001 different message lengths.
    for length in range(1001):

        # Generate random key, nonce and plaintext.
        key, nonce, plain = (
            rng.randbytes(16),
            rng.randbytes(8),
            rng.randbytes(length)
        )

        # Generate reference ciphertext using PyCryptodome.
        expected = AES.new(
            key,
            AES.MODE_CTR,
            nonce=nonce,
            initial_value=0
        ).encrypt(plain)

        # Encrypt using our implementation.
        ciphertext = ctr_crypt(key, nonce, plain)

        # Verify CTR does not add padding.
        assert len(ciphertext) == length

        # V2: Compare our ciphertext with PyCryptodome.
        assert ciphertext == expected, length

        # V3: Decrypt our ciphertext and recover the original plaintext.
        assert ctr_crypt(key, nonce, ciphertext) == plain, length

        # V4 is also covered by empty and partial-block messages.


# V4: Verify counter overflow protection.
def test_ctr_refuses_wraparound():

    nonce = bytes(8)

    # Maximum possible value of a 64-bit counter.
    last_counter = (1 << 64) - 1

    # Generate AES round keys.
    keys = expand_key(_KEY)

    # Create a reference CTR implementation using the last counter.
    expected = AES.new(
        _KEY,
        AES.MODE_CTR,
        nonce=nonce,
        initial_value=last_counter
    )

    # V2 + V4: One final block is allowed.
    assert _ctr_with_round_keys(
        keys, nonce, bytes(16), last_counter
    ) == expected.encrypt(bytes(16))

    # V4: Processing 17 bytes requires a second counter block.
    # This would cause counter overflow.
    with pytest.raises(OverflowError):
        _ctr_with_round_keys(
            keys, nonce, bytes(17), last_counter
        )


# V4: Validate inputs even when the plaintext is empty.
def test_ctr_validates_key_nonce_and_data_on_empty_input():

    # Invalid key length: AES-128 requires 16 bytes.
    with pytest.raises(ValueError):
        ctr_crypt(bytes(15), bytes(8), b"")

    # Invalid nonce lengths: our CTR requires exactly 8 bytes.
    for nonce_length in (0, 7, 9):
        with pytest.raises(ValueError):
            ctr_crypt(_KEY, bytes(nonce_length), b"")

    # Invalid data types.
    for args in [
        (bytearray(16), bytes(8), b""),
        (_KEY, bytearray(8), b""),
        (_KEY, bytes(8), bytearray())
    ]:
        with pytest.raises(TypeError):
            ctr_crypt(*args)
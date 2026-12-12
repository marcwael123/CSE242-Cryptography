"""Validate AES substitution tables, key expansion and block operations."""

import random

import pytest
from Crypto.Cipher import AES

from cse242crypto.aes import INV_SBOX, SBOX, decrypt_block, encrypt_block, expand_key


# NIST FIPS 197-upd1, Table 4 (row-major order).
_FIPS_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)

# NIST FIPS 197-upd1, Table 6 (row-major order).
_FIPS_INV_SBOX = bytes.fromhex(
    "52096ad53036a538bf40a39e81f3d7fb"
    "7ce339829b2fff87348e4344c4dee9cb"
    "547b9432a6c2233dee4c950b42fac34e"
    "082ea16628d924b2765ba2496d8bd125"
    "72f8f66486689816d4a45ccc5d65b692"
    "6c704850fdedb9da5e154657a78d9d84"
    "90d8ab008cbcd30af7e45805b8b34506"
    "d02c1e8fca3f0f02c1afbd0301138a6b"
    "3a9111414f67dcea97f2cfcef0b4e673"
    "96ac7422e7ad3585e2f937e81c75df6e"
    "47f11a711d29c5896fb7620eaa18be1b"
    "fc563e4bc6d279209adbc0fe78cd5af4"
    "1fdda8338807c731b11210592780ec5f"
    "60517fa919b54a0d2de57a9f93c99cef"
    "a0e03b4dae2af5b0c8ebbb3c83539961"
    "172b047eba77d626e169146355210c7d"
)


# V1: Check known S-box values from FIPS 197.
@pytest.mark.parametrize(
    ("original", "substituted"),
    [(0x00, 0x63), (0x01, 0x7C), (0x53, 0xED), (0xFF, 0x16)],
)
def test_sbox_known_values(original, substituted):
    assert SBOX[original] == substituted
    assert INV_SBOX[substituted] == original


# V1: Compare all 256 generated S-box values
# against the official FIPS 197 tables.
@pytest.mark.parametrize(
    ("actual", "expected"),
    [(SBOX, _FIPS_SBOX), (INV_SBOX, _FIPS_INV_SBOX)],
    ids=["forward", "inverse"],
)
def test_sbox_matches_fips_table(actual, expected):
    assert actual == expected


# Structural validation: Check that each S-box contains
# exactly 256 unique byte values.
@pytest.mark.parametrize("table", [SBOX, INV_SBOX], ids=["forward", "inverse"])
def test_sbox_is_byte_permutation(table):
    assert isinstance(table, bytes)
    assert len(table) == 256
    assert set(table) == set(range(256))


# V3 (component-level): Check that substitution
# and inverse substitution recover the original byte.
def test_sbox_round_trips():
    for value in range(256):
        assert INV_SBOX[SBOX[value]] == value
        assert SBOX[INV_SBOX[value]] == value


# V1: Compare all 11 generated round keys against
# the official FIPS 197 key expansion example.
def test_fips_key_schedule():
    # FIPS 197-upd1 Appendix A.1.
    round_keys = """
        2b7e151628aed2a6abf7158809cf4f3c
        a0fafe1788542cb123a339392a6c7605
        f2c295f27a96b9435935807a7359f67f
        3d80477d4716fe3e1e237e446d7a883b
        ef44a541a8525b7fb671253bdb0bad00
        d4d1c6f87c839d87caf2b8bc11f915bc
        6d88a37a110b3efddbf98641ca0093fd
        4e54f70e5f5fc9f384a64fb24ea6dc4f
        ead27321b58dbad2312bf5607f8d292f
        ac7766f319fadc2128d12941575c006e
        d014f9a8c9ee2589e13f0cc8b6630ca6
    """
    expected = [bytes.fromhex(key) for key in round_keys.split()]
    assert expand_key(expected[0]) == expected


# V4: Reject keys that are not exactly 16 bytes.
@pytest.mark.parametrize("key", [b"", bytes(15), bytes(17), bytes(24), bytes(32)])
def test_key_expansion_rejects_wrong_length(key):
    with pytest.raises(ValueError):
        expand_key(key)


# V4: Reject an unsupported key data type.
def test_key_expansion_rejects_non_bytes():
    with pytest.raises(TypeError):
        expand_key(bytearray(16))


# V1: Official AES test vectors.
# FIPS 197-upd1 Appendix B and original FIPS 197 Appendix C.1.
# Each vector contains (key, plaintext, expected ciphertext).
_AES_VECTORS = [
    ("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
     "3925841d02dc09fbdc118597196a0b32"),
    ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
     "69c4e0d86a7b0430d8cdb78070b4c55a"),
]


# V1: Verify encryption against official expected ciphertext.
@pytest.mark.parametrize(("key", "plain", "cipher"), _AES_VECTORS)
def test_aes_encrypt_known_answers(key, plain, cipher):
    assert encrypt_block(bytes.fromhex(plain), bytes.fromhex(key)) == bytes.fromhex(cipher)


# V1: Verify decryption against official expected plaintext.
@pytest.mark.parametrize(("key", "plain", "cipher"), _AES_VECTORS)
def test_aes_decrypt_known_answers(key, plain, cipher):
    assert decrypt_block(bytes.fromhex(cipher), bytes.fromhex(key)) == bytes.fromhex(plain)


# V2 + V3: Random cross-check and round-trip testing.
def test_aes_reference_and_round_trips():

    # Fixed seed to make random tests reproducible.
    rng = random.Random(242)

    # Generate 1000 random test cases.
    for _ in range(1000):

        # Generate a random key, plaintext and ciphertext.
        key, plain, arbitrary_cipher = (rng.randbytes(16) for _ in range(3))

        # Create an AES reference using PyCryptodome.
        reference = AES.new(key, AES.MODE_ECB)

        # Encrypt using our implementation.
        cipher = encrypt_block(plain, key)

        # V2: Compare our encryption with PyCryptodome.
        assert cipher == reference.encrypt(plain)

        # V2: Compare our decryption with PyCryptodome.
        assert decrypt_block(arbitrary_cipher, key) == reference.decrypt(arbitrary_cipher)

        # V3: Decrypt our ciphertext and recover the original plaintext.
        assert decrypt_block(cipher, key) == plain


# V4: Reject blocks that are not exactly 16 bytes.
# Test both encryption and decryption.
@pytest.mark.parametrize("operation", [encrypt_block, decrypt_block])
@pytest.mark.parametrize("bad_length", [0, 15, 17])
def test_aes_rejects_invalid_block_length(operation, bad_length):
    with pytest.raises(ValueError):
        operation(bytes(bad_length), bytes(16))


# V4: Reject invalid key lengths and unsupported data types.
@pytest.mark.parametrize("operation", [encrypt_block, decrypt_block])
def test_aes_rejects_invalid_key_and_non_bytes(operation):

    # Invalid key length.
    with pytest.raises(ValueError):
        operation(bytes(16), bytes(15))

    # Invalid block type.
    with pytest.raises(TypeError):
        operation(bytearray(16), bytes(16))

    # Invalid key type.
    with pytest.raises(TypeError):
        operation(bytes(16), bytearray(16))

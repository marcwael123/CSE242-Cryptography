"""AES-128 block operations."""

from .gf256 import gf_inv, gf_mul


def _rotl8(b: int, n: int) -> int:
    """Rotate a byte left by n bits."""
    return ((b << n) | (b >> (8 - n))) & 0xFF


def _affine(b: int) -> int:
    """Apply the AES affine transformation to an inverse byte."""
    return (
        b
        ^ _rotl8(b, 1)
        ^ _rotl8(b, 2)
        ^ _rotl8(b, 3)
        ^ _rotl8(b, 4)
        ^ 0x63
    )


def _build_inverse_sbox(sbox: bytes) -> bytes:
    """Reverse each substitution in the forward S-box."""
    inverse = bytearray(256)
    for original, substituted in enumerate(sbox):
        inverse[substituted] = original
    return bytes(inverse)
# Example:
# SBOX     = [2, 0, 3, 1]
# INV_SBOX = [1, 3, 0, 2]
#
# Forward: SBOX[0] = 2
# Reverse: INV_SBOX[2] = 0
#
# Real AES example:
# SBOX[0x53] = 0xED
# INV_SBOX[0xED] = 0x53


# Build both immutable tables once when this module is imported.
SBOX = bytes(_affine(gf_inv(a)) for a in range(256))
INV_SBOX = _build_inverse_sbox(SBOX)


def _require_bytes(value: bytes, name: str, length: int | None = None) -> None:
    """Validate a byte string and, when required, its exact length."""
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if length is not None and len(value) != length:
        raise ValueError(f"{name} must contain exactly {length} bytes")


def expand_key(key16: bytes) -> list[bytes]:
    _require_bytes(key16, "key", 16)

    words = []

    # Split the original key into 4 words
    for i in range(0, 16, 4):
        words.append(key16[i:i+4])

    rcon = 1

    # Generate the remaining 40 words
    for i in range(4, 44):
        word = words[-1]

        if i % 4 == 0:
            word = word[1:] + word[:1]       # RotWord
            word = word.translate(SBOX)      # SubWord
            word = bytes([word[0] ^ rcon]) + word[1:]
            rcon = gf_mul(rcon, 2)

        new_word = _xor_bytes(words[i-4], word)
        words.append(new_word)

    # Generate 11 round keys
    round_keys = []

    for i in range(0, 44, 4):
        key = words[i] + words[i+1] + words[i+2] + words[i+3]
        round_keys.append(key)

    return round_keys

# Example: AES-128 Key Expansion
# Original key: 000102030405060708090A0B0C0D0E0F
#
# Step 1: Split the key into four words (4 bytes each).
# W0 = 00 01 02 03
# W1 = 04 05 06 07
# W2 = 08 09 0A 0B
# W3 = 0C 0D 0E 0F
#
# Step 2: Generate W4 (index % 4 == 0).
# Take W3:     0C 0D 0E 0F
# RotWord:     0D 0E 0F 0C
# SubWord:     D7 AB 76 FE
# XOR Rcon:    D6 AB 76 FE  (Rcon = 01)
# XOR W0:      D6 AA 74 FD
#
# W4 = D6 AA 74 FD
#
# Step 3: Generate normal words using XOR only.
# W5 = W4 ^ W1 = D2 AF 72 FA
# W6 = W5 ^ W2 = DA A6 78 F1
# W7 = W6 ^ W3 = D6 AB 76 FE
#
# Step 4: Group every four words into a round key.
# Round key 0 = W0 + W1 + W2 + W3
# Round key 1 = W4 + W5 + W6 + W7
#
# Repeat until W43.
# Rcon sequence: 01, 02, 04, 08, 10, 20, 40, 80, 1B, 36
#
# Final output: 44 words = 11 round keys = 176 bytes.


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    result = bytearray()

    for a, b in zip(left, right):
        result.append(a ^ b)

    return bytes(result)
# Example:
# left   = [1, 2, 3]
# right  = [5, 6, 7]
#
# Loop 1: 1 ^ 5 = 4 -> result = [4]
# Loop 2: 2 ^ 6 = 4 -> result = [4, 4]
# Loop 3: 3 ^ 7 = 4 -> result = [4, 4, 4]
#
# Return bytes([4, 4, 4])

def _shift_rows(state: bytes, direction: int) -> bytes:
    result = bytearray()

    for column in range(4):
        for row in range(4):

            source_column = (column + direction * row) % 4

            index = 4 * source_column + row

            result.append(state[index])

    return bytes(result)
# Example: ShiftRows with direction = 1
#
# Original state:       After ShiftRows:
#  0   4   8  12         0   4   8  12
#  1   5   9  13         5   9  13   1
#  2   6  10  14        10  14   2   6
#  3   7  11  15        15   3   7  11
#
# Row 0: No shift
# Row 1: Rotate left by 1
# Row 2: Rotate left by 2
# Row 3: Rotate left by 3
#
# Output (column by column):
# [0, 5, 10, 15,
#  4, 9, 14, 3,
#  8, 13, 2, 7,
#  12, 1, 6, 11]
#
# direction = -1 reverses the operation.

# Fixed field products are calculated once using GF256 multiplication.
_FIELD_PRODUCTS = {}

for factor in (1, 2, 3, 9, 11, 13, 14):
    table = bytearray()

    for value in range(256):
        table.append(gf_mul(value, factor))

    _FIELD_PRODUCTS[factor] = bytes(table)


def _mix_columns(state: bytes,
                 coefficients: tuple[int, int, int, int]) -> bytes:

    p0 = _FIELD_PRODUCTS[coefficients[0]]
    p1 = _FIELD_PRODUCTS[coefficients[1]]
    p2 = _FIELD_PRODUCTS[coefficients[2]]
    p3 = _FIELD_PRODUCTS[coefficients[3]]

    output = bytearray()

    for index in range(0, 16, 4):

        a, b, c, d = state[index:index + 4]

        new_a = p0[a] ^ p1[b] ^ p2[c] ^ p3[d]
        new_b = p3[a] ^ p0[b] ^ p1[c] ^ p2[d]
        new_c = p2[a] ^ p3[b] ^ p0[c] ^ p1[d]
        new_d = p1[a] ^ p2[b] ^ p3[c] ^ p0[d]

        output.append(new_a)
        output.append(new_b)
        output.append(new_c)
        output.append(new_d)

    return bytes(output)
# Example: MixColumns during encryption
#
# coefficients = (2, 3, 1, 1)
#
# Original column:
# a = 1
# b = 2
# c = 3
# d = 4
#
# Select lookup tables:
# p0 = _FIELD_PRODUCTS[2]
# p1 = _FIELD_PRODUCTS[3]
# p2 = _FIELD_PRODUCTS[1]
# p3 = _FIELD_PRODUCTS[1]
#
# First output byte:
# new_a = p0[1] ^ p1[2] ^ p2[3] ^ p3[4]
#       = 2 ^ 6 ^ 3 ^ 4
#       = 3
#
# Second output byte:
# new_b = p3[1] ^ p0[2] ^ p1[3] ^ p2[4]
#       = 1 ^ 4 ^ 5 ^ 4
#       = 4
#
# Third output byte:
# new_c = p2[1] ^ p3[2] ^ p0[3] ^ p1[4]
#       = 1 ^ 2 ^ 6 ^ 12
#       = 9
#
# Fourth output byte:
# new_d = p1[1] ^ p2[2] ^ p3[3] ^ p0[4]
#       = 3 ^ 2 ^ 3 ^ 8
#       = 10
#
# Original column: [1, 2, 3, 4]
# New column:      [3, 4, 9, 10]
#
# Repeat the same process for all four columns.
# Return the resulting 16 bytes.

def _encrypt_with_round_keys(
    block: bytes, round_keys: list[bytes]
) -> bytes:

    # Initial AddRoundKey
    state = _xor_bytes(block, round_keys[0])

    # Rounds 1 to 9
    for i in range(1, 10):

        state = state.translate(SBOX)             # SubBytes
        state = _shift_rows(state, 1)             # ShiftRows
        state = _mix_columns(state, (2, 3, 1, 1)) # MixColumns
        state = _xor_bytes(state, round_keys[i])  # AddRoundKey

    # Final round (Round 10)
    state = state.translate(SBOX)
    state = _shift_rows(state, 1)
    state = _xor_bytes(state, round_keys[10])

    return state


def encrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128."""
    _require_bytes(block16, "block", 16)
    return _encrypt_with_round_keys(block16, expand_key(key16))


def _decrypt_with_round_keys(
    block: bytes, round_keys: list[bytes]
) -> bytes:

    # Initial AddRoundKey using K10
    state = _xor_bytes(block, round_keys[10])

    # Rounds 9 down to 1
    for i in range(9, 0, -1):

        state = _shift_rows(state, -1)            # InvShiftRows
        state = state.translate(INV_SBOX)         # InvSubBytes
        state = _xor_bytes(state, round_keys[i])  # AddRoundKey
        state = _mix_columns(state, (14, 11, 13, 9))

    # Final round
    state = _shift_rows(state, -1)
    state = state.translate(INV_SBOX)
    state = _xor_bytes(state, round_keys[0])

    return state


def decrypt_block(block16: bytes, key16: bytes) -> bytes:

    _require_bytes(block16, "block", 16)

    round_keys = expand_key(key16)

    plaintext = _decrypt_with_round_keys(block16, round_keys)

    return plaintext
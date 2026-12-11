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
    """Expand a 16-byte AES-128 key into eleven 16-byte round keys."""
    _require_bytes(key16, "key", 16)
    words = [key16[index:index + 4] for index in range(0, 16, 4)]
    rcon = 1

    for index in range(4, 44):
        word = words[-1]
        if index % 4 == 0:
            # RotWord moves the first byte to the end. SubWord uses the S-box.
            word = (word[1:] + word[:1]).translate(SBOX)
            word = bytes([word[0] ^ rcon]) + word[1:]
            rcon = gf_mul(rcon, 2)
        words.append(bytes(left ^ right for left, right in zip(words[index - 4], word)))

    return [b"".join(words[index:index + 4]) for index in range(0, 44, 4)]


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR corresponding bytes, using only the shared length."""
    return bytes(a ^ b for a, b in zip(left, right))


def _shift_rows(state: bytes, direction: int) -> bytes:
    """Rotate AES rows left (1) or right (-1) in column-major order."""
    return bytes(
        state[4 * ((column + direction * row) % 4) + row]
        for column in range(4)
        for row in range(4)
    )


# Fixed field products are calculated once using GF256 multiplication.
_FIELD_PRODUCTS = {
    factor: bytes(gf_mul(value, factor) for value in range(256))
    for factor in (1, 2, 3, 9, 11, 13, 14)
}


def _mix_columns(state: bytes, coefficients: tuple[int, int, int, int]) -> bytes:
    """Apply a circulant matrix over GF(2^8) to each state column."""
    p0, p1, p2, p3 = (_FIELD_PRODUCTS[factor] for factor in coefficients)
    output = bytearray()
    for index in range(0, 16, 4):
        a, b, c, d = state[index:index + 4]
        # Each subsequent matrix row rotates the coefficient order right.
        output.extend((
            p0[a] ^ p1[b] ^ p2[c] ^ p3[d],
            p3[a] ^ p0[b] ^ p1[c] ^ p2[d],
            p2[a] ^ p3[b] ^ p0[c] ^ p1[d],
            p1[a] ^ p2[b] ^ p3[c] ^ p0[d],
        ))
    return bytes(output)


def _encrypt_with_round_keys(block: bytes, round_keys: list[bytes]) -> bytes:
    """Encrypt a block using an already expanded AES-128 key."""
    # Byte offset 4 * column + row is the AES column-major state layout.
    state = _xor_bytes(block, round_keys[0])
    for round_key in round_keys[1:-1]:
        state = _shift_rows(state.translate(SBOX), 1)
        state = _mix_columns(state, (2, 3, 1, 1))
        state = _xor_bytes(state, round_key)

    state = _shift_rows(state.translate(SBOX), 1)
    return _xor_bytes(state, round_keys[-1])


def encrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128."""
    _require_bytes(block16, "block", 16)
    return _encrypt_with_round_keys(block16, expand_key(key16))


def _decrypt_with_round_keys(block: bytes, round_keys: list[bytes]) -> bytes:
    """Decrypt a block using an already expanded AES-128 key."""
    state = _xor_bytes(block, round_keys[-1])
    for round_key in reversed(round_keys[1:-1]):
        state = _shift_rows(state, -1).translate(INV_SBOX)
        state = _xor_bytes(state, round_key)
        state = _mix_columns(state, (14, 11, 13, 9))

    state = _shift_rows(state, -1).translate(INV_SBOX)
    return _xor_bytes(state, round_keys[0])


def decrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Decrypt one 16-byte block with AES-128."""
    _require_bytes(block16, "block", 16)
    return _decrypt_with_round_keys(block16, expand_key(key16))

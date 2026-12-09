"""AES-128 block operations."""

from .gf256 import gf_inv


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


def expand_key(key16: bytes) -> list[bytes]:
    """Expand a 16-byte AES-128 key into eleven 16-byte round keys."""
    raise NotImplementedError


def encrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128."""
    raise NotImplementedError


def decrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Decrypt one 16-byte block with AES-128."""
    raise NotImplementedError

"""HMAC-SHA256 (RFC 2104) built on our own SHA-256."""
from .sha256 import sha256

_BLOCK = 64  # SHA-256 block size in bytes


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC(K, m) = H((K' xor opad) || H((K' xor ipad) || m))"""
    if isinstance(key, int):
        raise TypeError("key must be bytes-like")
    if isinstance(message, int):
        raise TypeError("message must be bytes-like")
    key = bytes(key)
    message = bytes(message)

    # Keys longer than one block are hashed first; shorter ones are zero-padded.
    if len(key) > _BLOCK:
        key = sha256(key)
    key = key.ljust(_BLOCK, b"\x00")

    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)

    inner = sha256(ipad + message)
    return sha256(opad + inner)

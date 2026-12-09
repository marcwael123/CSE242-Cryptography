"""AES-128 block operations."""


def expand_key(key16: bytes) -> list[bytes]:
    """Expand a 16-byte AES-128 key into eleven 16-byte round keys."""
    raise NotImplementedError


def encrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128."""
    raise NotImplementedError


def decrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Decrypt one 16-byte block with AES-128."""
    raise NotImplementedError

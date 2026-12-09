"""Padding and AES modes."""


def pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    """Apply PKCS#7 padding to a block boundary."""
    raise NotImplementedError


def pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    """Remove PKCS#7 padding and reject invalid padding."""
    raise NotImplementedError


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Pad and encrypt arbitrary-length plaintext with AES-CBC."""
    raise NotImplementedError


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-CBC ciphertext and remove its padding."""
    raise NotImplementedError


def ctr_crypt(key: bytes, nonce8: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt arbitrary-length data with AES-CTR."""
    raise NotImplementedError

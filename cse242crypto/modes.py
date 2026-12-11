"""Padding and AES modes."""


from .aes import (
    _decrypt_with_round_keys,
    _encrypt_with_round_keys,
    _require_bytes,
    _xor_bytes,
    expand_key,
)

_BLOCK_SIZE = 16


def _validate_padding_input(data: bytes, block: int) -> None:
    _require_bytes(data, "data")
    if not isinstance(block, int) or isinstance(block, bool):
        raise TypeError("block size must be an integer")
    if not 1 <= block <= 255:
        raise ValueError("block size must be between 1 and 255")


def pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    """Append PKCS#7 padding, including a full block for aligned input."""
    _validate_padding_input(data, block)
    count = block - len(data) % block
    return data + bytes([count]) * count


def pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    """Remove PKCS#7 padding or raise ValueError for malformed padding."""
    _validate_padding_input(data, block)
    if not data or len(data) % block:
        raise ValueError("padded data must contain complete blocks")
    count = data[-1]
    if not 1 <= count <= block or data[-count:] != bytes([count]) * count:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-count]


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Pad and encrypt arbitrary-length plaintext using a supplied 16-byte IV."""
    _require_bytes(iv, "IV", _BLOCK_SIZE)
    round_keys = expand_key(key)
    padded = pkcs7_pad(plaintext, _BLOCK_SIZE)

    ciphertext = bytearray()
    previous = iv
    for offset in range(0, len(padded), _BLOCK_SIZE):
        block = padded[offset:offset + _BLOCK_SIZE]
        previous = _encrypt_with_round_keys(_xor_bytes(block, previous), round_keys)
        ciphertext.extend(previous)
    return bytes(ciphertext)


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-CBC ciphertext and remove its PKCS#7 padding."""
    _require_bytes(iv, "IV", _BLOCK_SIZE)
    _require_bytes(ciphertext, "ciphertext")
    if not ciphertext or len(ciphertext) % _BLOCK_SIZE:
        raise ValueError("CBC ciphertext must contain complete blocks")
    round_keys = expand_key(key)

    plaintext = bytearray()
    previous = iv
    for offset in range(0, len(ciphertext), _BLOCK_SIZE):
        block = ciphertext[offset:offset + _BLOCK_SIZE]
        decrypted = _decrypt_with_round_keys(block, round_keys)
        plaintext.extend(_xor_bytes(decrypted, previous))
        previous = block
    return pkcs7_unpad(bytes(plaintext), _BLOCK_SIZE)


def _ctr_with_round_keys(
    round_keys: list[bytes], nonce8: bytes, data: bytes, initial_counter: int
) -> bytes:
    """Apply the CTR keystream starting at the given unsigned counter."""
    blocks = (len(data) + _BLOCK_SIZE - 1) // _BLOCK_SIZE
    counter_limit = 1 << 64
    if not 0 <= initial_counter < counter_limit or blocks > counter_limit - initial_counter:
        raise OverflowError("CTR counter would exceed 64 bits")

    output = bytearray()
    for index in range(blocks):
        counter = initial_counter + index
        counter_block = nonce8 + counter.to_bytes(8, "big")
        keystream = _encrypt_with_round_keys(counter_block, round_keys)
        offset = index * _BLOCK_SIZE
        output.extend(_xor_bytes(data[offset:offset + _BLOCK_SIZE], keystream))
    return bytes(output)


def ctr_crypt(key: bytes, nonce8: bytes, data: bytes) -> bytes:
    """Apply AES-CTR with an 8-byte nonce and a big-endian counter starting at 0."""
    _require_bytes(nonce8, "nonce", 8)
    _require_bytes(data, "data")
    return _ctr_with_round_keys(expand_key(key), nonce8, data, initial_counter=0)

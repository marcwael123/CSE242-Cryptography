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
# Example:
# data = b"HELLO"
# block = 16
#
# len(data) = 5
# count = 16 - (5 % 16)
# count = 11
#
# Padding = [11, 11, 11, 11, 11, 11,
#            11, 11, 11, 11, 11]
#
# Original length = 5 bytes
# Padding length  = 11 bytes
# Final length    = 16 bytes
#
# If len(data) = 16:
# count = 16 - (16 % 16) = 16
# Add a complete padding block.

def pkcs7_unpad(data: bytes, block: int = 16) -> bytes:

    _validate_padding_input(data, block)

    # Check that data is not empty
    if len(data) == 0:
        raise ValueError("Empty data")

    # Check that data contains complete blocks
    if len(data) % block != 0:
        raise ValueError("Invalid data length")

    # Get the number of padding bytes
    count = data[-1]

    # Check the padding count
    if count < 1 or count > block:
        raise ValueError("invalid PKCS#7 padding")

    # Check every padding byte
    for value in data[-count:]:
        if value != count:
            raise ValueError("invalid PKCS#7 padding")

    # Remove padding
    return data[:-count]
# Example:
# data = bytes([10, 20, 2, 2])
# block = 4
#
# len(data) = 4
# 4 % 4 = 0 -> Valid length
#
# count = data[-1] = 2
#
# data[-count:] = [2, 2]
#
# Loop 1: value = 2 -> Valid
# Loop 2: value = 2 -> Valid
#
# return data[:-2]
# Result: bytes([10, 20])


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:

    _require_bytes(iv, "IV", _BLOCK_SIZE)

    round_keys = expand_key(key)
    padded = pkcs7_pad(plaintext, _BLOCK_SIZE)

    ciphertext = bytearray()
    previous = iv

    for i in range(0, len(padded), _BLOCK_SIZE):

        # Get the current plaintext block
        block = padded[i:i + _BLOCK_SIZE]

        # XOR with IV or previous ciphertext
        xored = _xor_bytes(block, previous)

        # Encrypt the XOR result
        encrypted = _encrypt_with_round_keys(xored, round_keys)

        # Store encrypted block
        ciphertext.extend(encrypted)

        # Update previous for the next iteration
        previous = encrypted

    return bytes(ciphertext)
# Example: CBC encryption with three padded blocks
#
# Initially:
# previous = IV
# ciphertext = []
#
# Iteration 1:
# C1 = AES_encrypt(P1 XOR IV)
# ciphertext = [C1]
# previous = C1
#
# Iteration 2:
# C2 = AES_encrypt(P2 XOR C1)
# ciphertext = [C1, C2]
# previous = C2
#
# Iteration 3:
# C3 = AES_encrypt(P3 XOR C2)
# ciphertext = [C1, C2, C3]
# previous = C3
#
# Return C1 + C2 + C3 (48 bytes).


def cbc_decrypt(key: bytes, iv: bytes,
                ciphertext: bytes) -> bytes:

    _require_bytes(iv, "IV", _BLOCK_SIZE)
    _require_bytes(ciphertext, "ciphertext")

    if len(ciphertext) == 0:
        raise ValueError("Empty ciphertext")

    if len(ciphertext) % _BLOCK_SIZE != 0:
        raise ValueError("Invalid ciphertext length")

    round_keys = expand_key(key)

    plaintext = bytearray()
    previous = iv

    for i in range(0, len(ciphertext), _BLOCK_SIZE):

        # Get current ciphertext block
        block = ciphertext[i:i + _BLOCK_SIZE]

        # Decrypt using AES
        decrypted = _decrypt_with_round_keys(block, round_keys)

        # XOR with IV or previous ciphertext
        original = _xor_bytes(decrypted, previous)

        # Store plaintext
        plaintext.extend(original)

        # Save current ciphertext for next iteration
        previous = block

    # Remove padding
    return pkcs7_unpad(bytes(plaintext), _BLOCK_SIZE)
# Example: CBC decryption
#
# ciphertext = C1 + C2 + C3
# previous = IV
#
# Iteration 1:
# decrypted = AES_decrypt(C1)
# P1 = decrypted XOR IV
# plaintext = [P1]
# previous = C1
#
# Iteration 2:
# decrypted = AES_decrypt(C2)
# P2 = decrypted XOR C1
# plaintext = [P1, P2]
# previous = C2
#
# Iteration 3:
# decrypted = AES_decrypt(C3)
# P3 = decrypted XOR C2
# plaintext = [P1, P2, P3]
# previous = C3
#
# Remove padding from the combined plaintext.
# Return the original message.


def _ctr_with_round_keys(
    round_keys, nonce8, data, initial_counter
):

    blocks = (len(data) + 15) // 16

    counter_limit = 2 ** 64

    if initial_counter < 0 or initial_counter >= counter_limit:
        raise OverflowError("Invalid counter")

    if initial_counter + blocks > counter_limit:
        raise OverflowError("Counter overflow")

    output = bytearray()

    for index in range(blocks):

        # Generate counter
        counter = initial_counter + index

        # Convert counter to 8 bytes
        counter_bytes = counter.to_bytes(8, "big")

        # Construct 16-byte AES input
        counter_block = nonce8 + counter_bytes

        # Generate keystream
        keystream = _encrypt_with_round_keys(
            counter_block, round_keys
        )

        # Extract current data block
        offset = index * 16
        block = data[offset:offset + 16]

        # XOR data with keystream
        encrypted = _xor_bytes(block, keystream)

        # Store result
        output.extend(encrypted)

    return bytes(output)


def ctr_crypt(key: bytes, nonce8: bytes, data: bytes) -> bytes:

    _require_bytes(nonce8, "nonce", 8)
    _require_bytes(data, "data")

    round_keys = expand_key(key)

    return _ctr_with_round_keys(
        round_keys, nonce8, data, initial_counter=0
    )
# Example: CTR with 35 bytes of data
#
# blocks = (35 + 15) // 16 = 3
#
# Iteration 1:
# counter = 0
# counter_block = nonce + counter_bytes
# keystream = AES_encrypt(counter_block)
# XOR with data[0:16]
#
# Iteration 2:
# counter = 1
# keystream = AES_encrypt(nonce + counter_bytes)
# XOR with data[16:32]
#
# Iteration 3:
# counter = 2
# keystream = AES_encrypt(nonce + counter_bytes)
# XOR with data[32:35]
# Only 3 keystream bytes are used.
#
# Input length  = 35 bytes
# Output length = 35 bytes
# No padding required.
#
# Encryption and decryption use the same function.
"""AES finite-field arithmetic."""

_AES_POLYNOMIAL = 0x11B  # x^8 + x^4 + x^3 + x + 1 # 3lshan t2ll multiplication law zad 3n 9th bit


def _validate_byte(value: int) -> None:
    """Check that a field element is an integer in the byte range."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("GF256 elements must be integers")
    if not 0 <= value <= 0xFF:
        raise ValueError("GF256 elements must be in the range 0 to 255")


def gf_mul(a: int, b: int) -> int:
    """Multiply two AES field elements, each an integer from 0 to 255."""
    _validate_byte(a)
    _validate_byte(b)

    product = 0
    while b:
        # Each set bit of b contributes a shifted copy of a. XOR adds it.
        if b & 1:
            product ^= a

        # A left shift multiplies by x. Cancel any x^8 term with the modulus.
        a <<= 1
        if a & 0x100:
            a ^= _AES_POLYNOMIAL
        b >>= 1

    return product

# Example: gf_mul(130, 5)
# Start: a = 130, b = 5, product = 0
#
# Loop 1: b = 5 (101), last bit = 1
# product = 0 ^ 130 = 130
# a = 260 ^ 0x11B = 31 (overflow reduction)
# b = 2
#
# Loop 2: b = 2 (010), last bit = 0
# Skip XOR, product remains 130
# a = 62, b = 1
#
# Loop 3: b = 1 (001), last bit = 1
# product = 130 ^ 62 = 188
# a = 124, b = 0
#
# Stop: b == 0
# Return 188 (0xBC)


def gf_inv(a: int) -> int:
    """Return the AES field inverse of a byte, with zero mapped to zero."""
    _validate_byte(a)
    if a == 0:
        return 0

    # The nonzero elements form a group of order 255, so a^254 is a^-1.
    exponent = 254
    result = 1
    power = a
    while exponent:
        if exponent & 1:
            result = gf_mul(result, power)
        power = gf_mul(power, power)
        exponent >>= 1

    return result
# Example: gf_inv(2)
# Start: exponent = 254, result = 1, power = 2
#
# Loop | Exponent | Power | Result after multiplication
#   1  |   254    |   2   |   1   (skip: last bit = 0)
#   2  |   127    |   4   |   4
#   3  |    63    |  16   |  64
#   4  |    31    |  27   | 154
#   5  |    15    |  94   |  57
#   6  |     7    | 228   | 216
#   7  |     3    |  77   | 179
#   8  |     1    | 250   | 141
#
# After each iteration:
# power = gf_mul(power, power)
# exponent >>= 1
#
# Stop when exponent = 0
# Return 141 (0x8D)
# Verification: gf_mul(2, 141) = 1
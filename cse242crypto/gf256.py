"""AES finite-field arithmetic."""

_AES_POLYNOMIAL = 0x11B  # x^8 + x^4 + x^3 + x + 1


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

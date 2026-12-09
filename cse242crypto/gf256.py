"""AES finite-field arithmetic."""


def gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in the AES field with modulus x^8 + x^4 + x^3 + x + 1."""
    raise NotImplementedError


def gf_inv(a: int) -> int:
    """Return the AES field inverse, with zero mapped to zero."""
    raise NotImplementedError

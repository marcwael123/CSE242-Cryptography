"""Number-theory operations."""

from collections.abc import Sequence


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) such that g = gcd(a, b) = a*x + b*y."""
    raise NotImplementedError


def modinv(a: int, m: int) -> int:
    """Return the modular inverse of a. Raise ValueError if none exists."""
    raise NotImplementedError


def modexp(base: int, exp: int, mod: int) -> int:
    """Compute modular exponentiation using square-and-multiply."""
    raise NotImplementedError


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Test n for probable primality with Miller–Rabin."""
    raise NotImplementedError


def gen_prime(bits: int) -> int:
    """Generate a probable prime with the specified bit length."""
    raise NotImplementedError


def crt(residues: Sequence[int], moduli: Sequence[int]) -> int:
    """Combine residues using the Chinese Remainder Theorem."""
    raise NotImplementedError

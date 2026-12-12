"""Number-theory operations."""

from collections.abc import Sequence
import secrets


def _require_integer(value: int, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) such that g = gcd(a, b) = a*x + b*y."""
    _require_integer(a, "a")
    _require_integer(b, "b")
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    if old_r < 0:
        old_r, old_s, old_t = -old_r, -old_s, -old_t

    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Return the modular inverse of a. Raise ValueError if none exists."""
    _require_integer(a, "a")
    _require_integer(m, "m")
    if m <= 1:
        raise ValueError(f"Modulus must be greater than 1, got {m}.")

    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"Modular inverse does not exist for {a} mod {m} (gcd = {g}).")

    return x % m


def modexp(base: int, exp: int, mod: int) -> int:
    """Compute modular exponentiation using square-and-multiply."""
    _require_integer(base, "base")
    _require_integer(exp, "exp")
    _require_integer(mod, "mod")
    if mod <= 0:
        raise ValueError("Modulus must be positive.")
    if exp < 0:
        raise ValueError("Negative exponents are not supported.")
    if mod == 1:
        return 0

    result = 1
    base = base % mod

    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1

    return result


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Test n for probable primality with Miller–Rabin."""
    _require_integer(n, "n")
    _require_integer(rounds, "rounds")
    if rounds < 1:
        raise ValueError("rounds must be a positive integer")

    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    small_primes = (
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
        53, 59, 61, 67, 71, 73, 79, 83, 89, 97
    )
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    r = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = modexp(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = modexp(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def gen_prime(bits: int) -> int:
    """Generate a probable prime with the specified bit length."""
    _require_integer(bits, "bits")
    if bits < 2:
        raise ValueError("Bit length must be at least 2.")

    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def crt(residues: Sequence[int], moduli: Sequence[int]) -> int:
    """Combine residues using the Chinese Remainder Theorem."""
    if len(residues) != len(moduli) or not residues:
        raise ValueError("residues and moduli must be non-empty sequences of equal length.")

    for residue in residues:
        _require_integer(residue, "residue")

    total_modulus = 1
    for m in moduli:
        _require_integer(m, "modulus")
        if m <= 1:
            raise ValueError("All moduli must be greater than 1.")
        total_modulus *= m

    result = 0
    for r_i, m_i in zip(residues, moduli):
        n_i = total_modulus // m_i
        inv_i = modinv(n_i, m_i)
        result = (result + r_i * n_i * inv_i) % total_modulus

    return result
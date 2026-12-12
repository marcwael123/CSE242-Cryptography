"""Course RSA integer primitives and RSASSA-PKCS1-v1_5 with SHA-256."""

from dataclasses import dataclass

from . import numtheory
from .sha256 import sha256


def _require_integer(value: int, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")


def _validate_modulus(n: int) -> None:
    _require_integer(n, "n")
    if n < 15 or n % 2 == 0:
        raise ValueError("RSA modulus must be odd and at least 15")


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    def __post_init__(self) -> None:
        """Check the public parameters without attempting to factor n."""
        _validate_modulus(self.n)
        _require_integer(self.e, "e")
        if not 3 <= self.e < self.n or self.e % 2 == 0:
            raise ValueError("RSA public exponent must be odd and in [3, n)")
        if numtheory.is_probable_prime(self.n):
            raise ValueError("RSA public modulus must be composite")


@dataclass(frozen=True, repr=False)
class PrivateKey:
    n: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    q_inv: int

    def __post_init__(self) -> None:
        """Validate the immutable private key once, before it can be used."""
        _validate_modulus(self.n)
        for name in ("d", "p", "q", "dp", "dq", "q_inv"):
            _require_integer(getattr(self, name), name)

        if self.p <= 2 or self.q <= 2 or self.p == self.q or self.p * self.q != self.n:
            raise ValueError("RSA factors must be distinct odd primes with product n")

        p_order = self.p - 1
        q_order = self.q - 1
        if not 1 < self.d < self.n:
            raise ValueError("RSA private exponent must be in (1, n)")
        if numtheory.egcd(self.d, p_order)[0] != 1 or numtheory.egcd(self.d, q_order)[0] != 1:
            raise ValueError("RSA private exponent must be invertible modulo p-1 and q-1")
        if self.dp != self.d % p_order or self.dq != self.d % q_order:
            raise ValueError("RSA CRT exponents do not match d")
        if not 1 <= self.q_inv < self.p or self.q * self.q_inv % self.p != 1:
            raise ValueError("RSA CRT coefficient must be the inverse of q modulo p")

        # Miller-Rabin runs at construction only. Operations reuse the validated key.
        if not numtheory.is_probable_prime(self.p) or not numtheory.is_probable_prime(self.q):
            raise ValueError("RSA factors must be probable primes")


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[PublicKey, PrivateKey]:
    """Generate two distinct primes and an exactly bits-wide RSA modulus."""
    _require_integer(bits, "bits")
    _require_integer(e, "e")
    if bits < 512:
        raise ValueError("bits must be an integer of at least 512")
    if e < 3 or e % 2 == 0 or e.bit_length() >= bits:
        raise ValueError("e must be an odd integer from 3 to 2**(bits-1)-1")
    while True:
        p = numtheory.gen_prime(bits // 2)
        q = numtheory.gen_prime(bits - bits // 2)
        n = p * q
        if p == q or n.bit_length() != bits:
            continue
        try:
            d = numtheory.modinv(e, (p - 1) * (q - 1))
        except ValueError:
            continue
        if d == 1:
            continue
        return PublicKey(n, e), PrivateKey(
            n, d, p, q, d % (p - 1), d % (q - 1), numtheory.modinv(q, p)
        )


def _check_representative(value: int, modulus: int) -> None:
    _require_integer(value, "RSA representative")
    if not 0 <= value < modulus:
        raise ValueError("RSA representative must be an integer in [0, n)")


def encrypt(m: int, public: PublicKey) -> int:
    """Apply the public RSA operation to an integer representative."""
    if not isinstance(public, PublicKey):
        raise TypeError("public must be an RSA PublicKey")
    _check_representative(m, public.n)
    return numtheory.modexp(m, public.e, public.n)


def decrypt(c: int, private: PrivateKey) -> int:
    """Apply the private RSA operation with CRT recombination."""
    if not isinstance(private, PrivateKey):
        raise TypeError("private must be an RSA PrivateKey")
    _check_representative(c, private.n)
    mp = numtheory.modexp(c, private.dp, private.p)
    mq = numtheory.modexp(c, private.dq, private.q)
    return mq + private.q * ((private.q_inv * (mp - mq)) % private.p)


# DER DigestInfo prefix for SHA-256 (RFC 8017, section 9.2, note 1).
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _encode(message: bytes, size: int) -> bytes:
    digest_info = _SHA256_PREFIX + sha256(message)
    pad_length = size - len(digest_info) - 3
    if pad_length < 8:
        raise ValueError("RSA modulus is too short for SHA-256 signature encoding")
    return b"\x00\x01" + b"\xff" * pad_length + b"\x00" + digest_info


def sign(message: bytes, private: PrivateKey) -> bytes:
    """Hash the message once and sign the full encoded block."""
    if not isinstance(private, PrivateKey):
        raise TypeError("private must be an RSA PrivateKey")
    size = (private.n.bit_length() + 7) // 8
    encoded = _encode(message, size)
    return decrypt(int.from_bytes(encoded, "big"), private).to_bytes(size, "big")


def verify(message: bytes, signature: bytes, public: PublicKey) -> bool:
    """Check signature width, range and the complete expected encoding."""
    if not isinstance(public, PublicKey):
        raise TypeError("public must be an RSA PublicKey")
    size = (public.n.bit_length() + 7) // 8
    if not isinstance(signature, bytes) or len(signature) != size or size < 62:
        return False
    value = int.from_bytes(signature, "big")
    if value >= public.n:
        return False
    recovered = encrypt(value, public).to_bytes(size, "big")
    return recovered == _encode(message, size)

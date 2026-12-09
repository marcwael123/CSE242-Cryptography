"""Course RSA integer primitives and RSASSA-PKCS1-v1_5 with SHA-256."""

from dataclasses import dataclass

from . import numtheory
from .sha256 import sha256


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int


@dataclass(frozen=True, repr=False)
class PrivateKey:
    n: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    q_inv: int


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[PublicKey, PrivateKey]:
    """Generate two distinct primes and an exactly bits-wide RSA modulus."""
    if type(bits) is not int or bits < 512:
        raise ValueError("bits must be an integer of at least 512")
    if type(e) is not int or e < 3 or e % 2 == 0 or e.bit_length() >= bits:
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
        return PublicKey(n, e), PrivateKey(
            n, d, p, q, d % (p - 1), d % (q - 1), numtheory.modinv(q, p)
        )


def _check_representative(value: int, modulus: int) -> None:
    if type(value) is not int or not 0 <= value < modulus:
        raise ValueError("RSA representative must be an integer in [0, n)")


def encrypt(m: int, public: PublicKey) -> int:
    """Apply the public RSA operation to an integer representative."""
    _check_representative(m, public.n)
    return numtheory.modexp(m, public.e, public.n)


def decrypt(c: int, private: PrivateKey) -> int:
    """Apply the private RSA operation with CRT recombination."""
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
    size = (private.n.bit_length() + 7) // 8
    encoded = _encode(message, size)
    return decrypt(int.from_bytes(encoded, "big"), private).to_bytes(size, "big")


def verify(message: bytes, signature: bytes, public: PublicKey) -> bool:
    """Check signature width, range and the complete expected encoding."""
    size = (public.n.bit_length() + 7) // 8
    if not isinstance(signature, bytes) or len(signature) != size or size < 62:
        return False
    value = int.from_bytes(signature, "big")
    if value >= public.n:
        return False
    recovered = encrypt(value, public).to_bytes(size, "big")
    return recovered == _encode(message, size)

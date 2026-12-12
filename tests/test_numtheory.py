"""Validation tests for cse242crypto.numtheory (V1 - V4)."""

import math
import random
import pytest
from Crypto.Util.number import isPrime

from cse242crypto.numtheory import (
    crt,
    egcd,
    gen_prime,
    is_probable_prime,
    modexp,
    modinv,
)


def test_v1_mathematical_known_answers():
    """V1: Mathematical examples with known answers."""
    g, x, y = egcd(240, 46)
    assert g == 2
    assert 240 * x + 46 * y == 2

    assert modinv(3, 11) == 4
    assert modinv(17, 3120) == 2753

    assert modexp(4, 13, 497) == 445
    assert modexp(2, 10, 1000) == 24

    assert is_probable_prime(2) is True
    assert is_probable_prime(3) is True
    assert is_probable_prime(104729) is True
    assert is_probable_prime(2**61 - 1) is True
    assert is_probable_prime(561) is False
    assert is_probable_prime(1105) is False
    assert is_probable_prime(1729) is False

    assert crt([2, 3, 2], [3, 5, 7]) == 23


def test_v2_random_crosscheck():
    """V2: At least 1000 random inputs cross-checked against Python built-ins."""
    rng = random.Random(242)

    for _ in range(1000):
        a = rng.randint(1, 10**18)
        b = rng.randint(1, 10**18)
        g, x, y = egcd(a, b)
        assert g == math.gcd(a, b)
        assert a * x + b * y == g

    for _ in range(1000):
        base = rng.randint(0, 10**30)
        exp = rng.randint(0, 10**15)
        mod = rng.randint(2, 10**30)
        assert modexp(base, exp, mod) == pow(base, exp, mod)

    count_inv = 0
    while count_inv < 1000:
        m = rng.randint(3, 10**18)
        a = rng.randint(1, m - 1)
        if math.gcd(a, m) == 1:
            inv = modinv(a, m)
            assert inv == pow(a, -1, m)
            assert (a * inv) % m == 1
            count_inv += 1


def test_v3_round_trips():
    """V3: Prime generation bit-length, primality, RSA-style round-trip, and CRT reconstruction."""
    for bits in (16, 32, 64, 128, 256):
        p = gen_prime(bits)
        assert p.bit_length() == bits
        assert p % 2 == 1
        assert is_probable_prime(p) is True

    p = gen_prime(64)
    q = gen_prime(64)
    while q == p:
        q = gen_prime(64)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = modinv(e, phi)

    msg = 1234567890123456789
    cipher = modexp(msg, e, n)
    plain = modexp(cipher, d, n)
    assert plain == msg

    dp = d % (p - 1)
    dq = d % (q - 1)
    mp = modexp(cipher % p, dp, p)
    mq = modexp(cipher % q, dq, q)
    assert crt([mp, mq], [p, q]) == msg


def test_v4_edge_cases():
    """V4: Edge cases and error handling."""
    assert egcd(0, 0) == (0, 1, 0)
    assert egcd(0, 15) == (15, 0, 1)
    assert egcd(15, 0) == (15, 1, 0)
    g, x, y = egcd(-12, 18)
    assert g == 6 and -12 * x + 18 * y == 6

    with pytest.raises(ValueError):
        modinv(6, 9)
    with pytest.raises(ValueError):
        modinv(0, 7)
    with pytest.raises(ValueError):
        modinv(3, 1)

    assert modexp(5, 0, 7) == 1
    assert modexp(0, 0, 7) == 1
    assert modexp(0, 5, 7) == 0
    assert modexp(123, 456, 1) == 0
    with pytest.raises(ValueError):
        modexp(2, -1, 7)
    with pytest.raises(ValueError):
        modexp(2, 3, 0)

    for small in (-5, -1, 0, 1, 4, 6, 8, 9, 10):
        assert is_probable_prime(small) is False

    with pytest.raises(ValueError):
        gen_prime(1)

    with pytest.raises(ValueError):
        crt([], [])
    with pytest.raises(ValueError):
        crt([1], [4, 5])
    with pytest.raises(ValueError):
        crt([1, 2], [4, 6])


@pytest.mark.parametrize("rounds", [0, -1])
def test_is_probable_prime_rejects_nonpositive_rounds(rounds):
    # Both factors exceed the small-prime filter, so this reaches Miller-Rabin.
    with pytest.raises(ValueError, match="rounds must be a positive integer"):
        is_probable_prime(101 * 103, rounds)


@pytest.mark.parametrize("invalid", [3.0, True, False])
def test_public_functions_reject_noninteger_inputs(invalid):
    for operation, args, argument in [
        (egcd, (invalid, 4), "a"),
        (egcd, (6, invalid), "b"),
        (modinv, (invalid, 11), "a"),
        (modinv, (3, invalid), "m"),
        (modexp, (invalid, 3, 5), "base"),
        (modexp, (2, invalid, 5), "exp"),
        (modexp, (2, 3, invalid), "mod"),
        (is_probable_prime, (invalid,), "n"),
        (is_probable_prime, (3, invalid), "rounds"),
        (gen_prime, (invalid,), "bits"),
        (crt, ([1, invalid], [3, 5]), "residue"),
        (crt, ([1, 2], [3, invalid]), "modulus"),
    ]:
        with pytest.raises(TypeError, match=f"^{argument} must be an integer$"):
            operation(*args)


def test_gen_prime_1024_bits_against_pycryptodome():
    prime = gen_prime(1024)
    assert prime.bit_length() == 1024
    assert isPrime(prime, false_positive_prob=2**-80)

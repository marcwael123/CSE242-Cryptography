"""SHA-256
"""
import struct

MASK = 0xFFFFFFFF


def _first_primes(count):
    primes = []
    n = 2
    while len(primes) < count:
        if all(n % p for p in primes if p * p <= n):
            primes.append(n)
        n += 1
    return primes


def _iroot(n, k):
    """Integer k-th root: the largest r such that r**k <= n (binary search)."""
    lo, hi = 0, 1 << (n.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


_PRIMES = _first_primes(64)
# floor(sqrt(p) * 2**32) has the integer part above bit 32; "& MASK" keeps the fraction.
_H0 = [_iroot(p << 64, 2) & MASK for p in _PRIMES[:8]]
_K = [_iroot(p << 96, 3) & MASK for p in _PRIMES]



def _rotr(x, n):
    """Rotate the 32-bit word x right by n bits."""
    return ((x >> n) | (x << (32 - n))) & MASK


def _ch(x, y, z):
    """Choose: for each bit, if x is 1 take y, else take z."""
    return (x & y) ^ ((~x & MASK) & z)


def _maj(x, y, z):
    """Majority: each output bit is the majority vote of x, y, z."""
    return (x & y) ^ (x & z) ^ (y & z)


def _big_sigma0(x):
    return _rotr(x, 2) ^ _rotr(x, 13) ^ _rotr(x, 22)


def _big_sigma1(x):
    return _rotr(x, 6) ^ _rotr(x, 11) ^ _rotr(x, 25)


def _small_sigma0(x):
    return _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)


def _small_sigma1(x):
    return _rotr(x, 17) ^ _rotr(x, 19) ^ (x >> 10)



# Padding

def _pad(data):
    """Append 0x80, then zeros, then the message length in bits (64-bit
    big-endian), so the total length is a multiple of 64 bytes."""
    bit_length = len(data) * 8
    padded = data + b"\x80"
    padded += b"\x00" * ((56 - len(padded)) % 64)  # leave exactly 8 bytes free
    padded += struct.pack(">Q", bit_length)
    return padded


# Compression function: processes one 64-byte block and updates the state

def _compress(state, block):
    # 1) Message schedule: 16 words from the block, expanded to 64 words
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        w.append(
            (_small_sigma1(w[t - 2]) + w[t - 7] + _small_sigma0(w[t - 15]) + w[t - 16])
            & MASK
        )

    # 2) 64 rounds on the working variables a..h
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = (h + _big_sigma1(e) + _ch(e, f, g) + _K[t] + w[t]) & MASK
        t2 = (_big_sigma0(a) + _maj(a, b, c)) & MASK
        h = g
        g = f
        f = e
        e = (d + t1) & MASK
        d = c
        c = b
        b = a
        a = (t1 + t2) & MASK

    # 3) Add the result to the previous state (feed-forward)
    return [(x + y) & MASK for x, y in zip(state, (a, b, c, d, e, f, g, h))]



# Public API

def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of data (bytes-like)."""
    if isinstance(data, int):
        raise TypeError("data must be bytes-like")
    data = bytes(data)
    padded = _pad(data)
    state = list(_H0)
    for i in range(0, len(padded), 64):
        state = _compress(state, padded[i:i + 64])
    return struct.pack(">8I", *state)

"""Benchmark: our SHA-256 / HMAC vs hashlib / hmac. Run: python -m benchmarks.bench_sha256_hmac"""
import hashlib
import hmac as ref_hmac
import os
import time

from cse242crypto.sha256 import sha256
from cse242crypto.mac import hmac_sha256


def timeit(fn, repeat=5):
    best = float("inf")
    for _ in range(repeat):
        t0 = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t0)
    return best


print(f"{'size':>10} | {'ours SHA (s)':>12} | {'hashlib (s)':>12} | {'slowdown':>9}")
for size in (64, 1024, 16 * 1024, 256 * 1024):
    data = os.urandom(size)
    ours = timeit(lambda: sha256(data))
    ref = timeit(lambda: hashlib.sha256(data).digest())
    print(f"{size:>10} | {ours:>12.6f} | {ref:>12.6f} | {ours / ref:>8.0f}x")

key = os.urandom(32)
data = os.urandom(16 * 1024)
ours = timeit(lambda: hmac_sha256(key, data))
ref = timeit(lambda: ref_hmac.new(key, data, hashlib.sha256).digest())
print(f"HMAC 16KB  | ours {ours:.6f}s | reference {ref:.6f}s | {ours / ref:.0f}x slower")

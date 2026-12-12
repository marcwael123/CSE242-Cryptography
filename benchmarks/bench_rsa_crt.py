"""Compare RSA decryption paths. Run: python -m benchmarks.bench_rsa_crt"""

from statistics import median
from time import perf_counter

from cse242crypto import numtheory, rsa


def main() -> None:
    public, private = rsa.generate_keypair()
    message = public.n // 2
    ciphertext = rsa.encrypt(message, public)
    samples = {"CRT": [], "Direct": []}

    # Both paths use project modexp. Key generation and validation are outside timing.
    for _ in range(15):
        start = perf_counter()
        crt_message = rsa.decrypt(ciphertext, private)
        samples["CRT"].append(perf_counter() - start)

        start = perf_counter()
        direct_message = numtheory.modexp(ciphertext, private.d, private.n)
        samples["Direct"].append(perf_counter() - start)

        if crt_message != message or direct_message != message:
            raise RuntimeError("RSA decryption paths returned different results")

    crt = median(samples["CRT"])
    direct = median(samples["Direct"])
    print(f"RSA-{public.n.bit_length()}, median of 15 decryptions per path")
    print(f"CRT: {crt * 1000:.2f} ms | Direct: {direct * 1000:.2f} ms")
    print(f"Direct / CRT: {direct / crt:.2f}x")


if __name__ == "__main__":
    main()

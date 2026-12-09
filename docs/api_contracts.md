# API contracts

The signatures below follow Section 4 of the Fall 2026 course PDF. Annotations for sequence inputs and opaque RSA keys describe the scaffold.


| Module | Signature and return |
| --- | --- |
| numtheory | `egcd(a, b) -> tuple[int, int, int]` |
| numtheory | `modinv(a, m) -> int` |
| numtheory | `modexp(base, exp, mod) -> int` |
| numtheory | `is_probable_prime(n, rounds=40) -> bool` |
| numtheory | `gen_prime(bits) -> int` |
| numtheory | `crt(residues, moduli) -> int` |
| gf256 | `gf_mul(a, b) -> int` |
| gf256 | `gf_inv(a) -> int` |
| aes | `expand_key(key16) -> list[bytes]` |
| aes | `encrypt_block(block16, key16) -> bytes` |
| aes | `decrypt_block(block16, key16) -> bytes` |
| modes | `pkcs7_pad(data, block=16) -> bytes` |
| modes | `pkcs7_unpad(data, block=16) -> bytes` |
| modes | `cbc_encrypt(key, iv, plaintext) -> bytes` |
| modes | `cbc_decrypt(key, iv, ciphertext) -> bytes` |
| modes | `ctr_crypt(key, nonce8, data) -> bytes` |
| sha256 | `sha256(data) -> bytes` |
| mac | `hmac_sha256(key, message) -> bytes` |
| rsa | `generate_keypair(bits=2048, e=65537) -> (public, private)` |
| rsa | `encrypt(m, public) -> int` |
| rsa | `decrypt(c, private) -> int` |
| rsa | `sign(message, private) -> bytes` |
| rsa | `verify(message, signature, public) -> bool` |

AES round keys are 16 bytes each, and there are eleven. SHA-256 yields 32 bytes. GF inversion maps zero to zero. Modular inverse raises `ValueError` when no inverse exists. Invalid PKCS#7 padding must raise an error.

## Decisions pending team approval

- RSA public and private key representation, including how CRT parameters are stored. The stubs use opaque `object` annotations for keys.
- CTR counter block layout, byte order, initial value and overflow behavior with the required eight-byte nonce. Confirm how SP 800-38A vector counter blocks map to the course API.
- File tool key and IV input, output format, tag and signature artifacts, and how the digest is surfaced while hashing for signing exactly once.

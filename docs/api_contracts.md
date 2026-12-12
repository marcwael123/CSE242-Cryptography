# API contracts

The public interfaces below follow Section 4 of the Fall 2026 course PDF.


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
| rsa | `generate_keypair(bits=2048, e=65537) -> tuple[PublicKey, PrivateKey]` |
| rsa | `encrypt(m, public) -> int` |
| rsa | `decrypt(c, private) -> int` |
| rsa | `sign(message, private) -> bytes` |
| rsa | `verify(message, signature, public) -> bool` |

AES round keys are 16 bytes each, and there are eleven. SHA-256 yields 32 bytes. GF inversion maps zero to zero. Modular inverse raises `ValueError` when no inverse exists. Invalid PKCS#7 padding raises `ValueError`.

## File tool integration

- RSA returns frozen `PublicKey(n, e)` and `PrivateKey(n, d, p, q, dp, dq, q_inv)` dataclasses. The file tool uses the default 2048-bit key pair and holds both objects in memory for the session.
- CBC accepts a 16-byte AES key and a 16-byte IV. The CLI prefixes the fresh IV to the ciphertext in `.enc`. PKCS#7 is handled inside the CBC functions.
- The separate 32-byte HMAC key authenticates the original file bytes. The CLI writes the raw tag and compares tags with `secrets.compare_digest`. The tag does not authenticate the encrypted artifact.
- Signing and verification take the original file bytes and hash them internally. The CLI separately computes the digest for the hexadecimal `.sha256` artifact. Passing that digest to `sign` would hash it again and produce a signature for a different message.
- CTR is available in the library. Its current public convention is an eight-byte nonce followed by a big-endian 64-bit counter starting at zero. The CLI uses CBC for file encryption.

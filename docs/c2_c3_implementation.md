# C2 and C3 implementation report

## 1. Architecture and file responsibilities

The course library builds modes on AES-128 and AES-128 on GF(2⁸). The public interfaces are the ones in the course brief. A mode expands the key once per call and reuses that schedule for every block.

| File | Responsibility |
| --- | --- |
| `cse242crypto/gf256.py` | Polynomial multiplication and inversion over the AES field |
| `cse242crypto/aes.py` | Substitution tables, AES-128 key expansion, and block transforms |
| `cse242crypto/modes.py` | PKCS#7 padding and the CBC and CTR message transforms |
| `tests/test_aes.py`, `tests/test_modes.py` | Standard vectors, independent reference checks, round trips and invalid inputs |
| `tests/test_gf256.py` | Regression coverage for finite-field arithmetic |

## 2. Function inventory and dependencies

| Functions | Role and dependencies |
| --- | --- |
| `gf_mul`, `gf_inv` | Shift and reduce field products. Compute inverses with square-and-multiply over field products. |
| `_rotl8`, `_affine`, `_build_inverse_sbox` | Rotate and combine the inverse byte, then reverse the generated substitution mapping. Table construction calls `gf_inv` for every input. |
| `expand_key`, `_require_bytes` | Validate a byte-string key and derive the schedule using SBOX and `gf_mul`. The validator also handles block, IV, nonce and message inputs. |
| `_xor_bytes`, `_shift_rows`, `_mix_columns` | Apply bytewise XOR, permute state positions, and apply a field matrix to each column. |
| `encrypt_block`, `_encrypt_with_round_keys` | Validate and expand the key at the public boundary. The internal function applies the forward round operations. |
| `decrypt_block`, `_decrypt_with_round_keys` | Validate and expand the key at the public boundary. The internal function applies the inverse round operations. |
| `pkcs7_pad`, `pkcs7_unpad`, `_validate_padding_input` | Validate the message and padding block size, append padding, or check and remove it. |
| `cbc_encrypt`, `cbc_decrypt` | Combine PKCS#7, XOR and the expanded-key AES block functions. |
| `ctr_crypt`, `_ctr_with_round_keys` | Validate the inputs, expand the key, then XOR the data with encrypted counter blocks. |

```text
CBC encrypt ── pad ── padding validation
            ├─ key expansion ── SBOX, GF multiplication
            └─ XOR and AES encrypt ── shared round operations
CBC decrypt ── key expansion, AES decrypt, XOR, unpad
CTR         ── key expansion, CTR loop ── AES encrypt, XOR
AES tables  ── field inverse ── field multiplication
```

## 3. Key expansion and AES data flow

**Key expansion.** Split the 16-byte key into four words of four bytes each. For word index i from 4 through 43, XOR the word at i−4 with a temporary copy of the preceding word. At each multiple of four, first rotate that temporary word one byte to the left, substitute each byte through SBOX, and XOR the first byte with Rcon. Rcon starts at 1 and each next value is the previous value multiplied by 2 in GF(2⁸). Group the 44 words into 11 round keys in generation order.

**State layout.** The byte at row r and column c is stored at offset `4*c+r`. Each consecutive four-byte slice is one column. ShiftRows moves row r left by r positions. InvShiftRows moves it right by r positions.

**Encryption.** XOR the input with K0. For K1 through K9 execute SubBytes → ShiftRows → MixColumns → AddRoundKey. Then execute SubBytes → ShiftRows → AddRoundKey with K10.

**Decryption.** XOR the ciphertext with K10. For K9 through K1 execute InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns. Finish with InvShiftRows → InvSubBytes → AddRoundKey with K0. XOR with the same key reverses AddRoundKey because each bit XORed twice returns to its starting value.

**Field arithmetic.** XOR adds polynomials with binary coefficients. Powers of x come from left shifts, and the modulus `0x11B` reduces degree-eight terms. A nonzero element has inverse a²⁵⁴, as a²⁵⁵ = 1. The forward S-box applies an affine transform to that inverse, with zero handled by the AES convention. MixColumns adds four field products per output byte. Its forward matrix starts with row (02, 03, 01, 01) and its inverse starts with (0e, 0b, 0d, 09). Each successive row rotates the coefficients right. The fixed products are generated once using `gf_mul` and kept in byte tables.

## 4. Message modes and validation

**PKCS#7.** With block size k, append p = k − (length mod k) copies of byte p. Aligned inputs receive a full padding block. Unpadding requires nonempty, block-aligned data, a count in 1 through k, and a suffix consisting entirely of that count byte. Valid block sizes range from 1 to 255.

**CBC.** Encrypt by XORing each padded plaintext block with the previous ciphertext block, starting with the caller’s 16-byte IV. Decrypt by applying inverse AES, then XORing with that same previous ciphertext block or IV. Remove padding after decrypting the whole message. The result of encryption is the ciphertext bytes alone. Callers keep the IV separately.

**CTR.** Encrypt each counter block and XOR it with the next message chunk. XOR with the same keystream recovers the original bytes. A partial chunk uses only the matching keystream prefix. The public output has the same length as the input.

**CTR convention for review.** The course PDF specifies an eight-byte nonce but leaves the encoding open. This branch uses the nonce as the first eight bytes and an unsigned 64-bit big-endian counter as the last eight. The public counter starts at zero. A request that would wrap raises `OverflowError`. The SP 800-38A vector starts at a nonzero counter and exercises the shared CTR core with the exact published initial block. PyCryptodome verifies the public zero-start convention. Confirm the convention before integration if the grader or team has a different one.

## 5. Complexity and security

AES-128 expansion and each block operation take constant time and space in the algorithmic sense because key and block lengths and round counts are fixed. For n message bytes, padding, CBC and CTR take O(n) time and O(n) memory for message and output buffers. CBC and CTR also retain a fixed 11-round schedule and small block temporaries. The generated substitution and field product tables have fixed size.

CBC requires a fresh unpredictable IV. CTR requires a unique nonce for each use under the same key. Reusing a key and nonce repeats the keystream and exposes the XOR of the plaintexts. Both modes provide confidentiality only and are malleable without authentication. CBC padding errors can become a padding oracle if exposed by a protocol. Python table lookups and comparisons provide no constant-time guarantee. This implementation is for coursework.

## 6. Validation

| Requirement | Evidence |
| --- | --- |
| GF256 and S-box regression | 65,536 field products, 255 nonzero inverses, every entry of the forward and inverse FIPS tables, and all byte round trips |
| Key schedule | Every one of the 44 words from FIPS 197-upd1 Appendix A.1, plus invalid key types and lengths |
| AES blocks | FIPS 197-upd1 Appendix B and original FIPS 197 Appendix C.1 in both directions. 1,000 seeded PyCryptodome checks per direction and 1,000 round trips. |
| PKCS#7 | Exact padding cases, custom block sizes, malformed inputs and 1,001 PyCryptodome padding comparisons |
| CBC | SP 800-38A F.2.1/F.2.2 unchanged for the published blocks. The required full padding block is checked separately. 1,001 seeded reference checks and round trips across every message length 0–1,000. |
| CTR | SP 800-38A F.5.1/F.5.2, a partial-vector prefix and counter boundary. 1,001 seeded public-API reference checks and round trips across every message length 0–1,000. |

Final full suite on Python 3.14.6: 73 passed, 0 failed, 17 skipped. The targeted milestone runs passed 7 key schedule cases, 2 encryption vector cases, 44 AES and GF256 cases after decryption, 14 padding cases, 8 CBC cases, and 4 CTR cases.

Reproduce with `python -m pip install -r requirements-dev.txt` and `python -m pytest -v`. PyCryptodome is a test-only dependency. AES, modes, and GF256 have no skipped test cases. The existing placeholders for HMAC, Number Theory, RSA, SHA-256, and the file-tool integration remain skipped.

## 7. Sources and AI disclosure

- AIU CSE242 Fall 2026 course specification, §§3–4, 6–7.
- [NIST FIPS 197-upd1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf), §§4–5 and Appendices A.1 and B.
- [Original NIST FIPS 197](https://csrc.nist.gov/files/pubs/fips/197/final/docs/fips-197.pdf), Appendix C.1.
- [NIST SP 800-38A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf), §§6.2 and 6.5 and Appendices B, F.2, and F.5.
- [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652#section-6.3), §6.3.

OpenAI Codex assisted with implementation, test design, verification, and preparation of this explanation on December 11, 2026.

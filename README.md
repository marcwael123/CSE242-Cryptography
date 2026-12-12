# CSE242 Cryptography

Alamein International University · Fall 2026 · Python 3.10+ · Four students

This project implements the CSE242 cryptographic primitives and demonstrates them through a local file tool.

| Path | Purpose |
| --- | --- |
| `cse242crypto/numtheory.py` | Extended Euclid, inverse, exponentiation, primality, prime generation and CRT |
| `cse242crypto/gf256.py` | AES finite-field multiplication and inversion |
| `cse242crypto/aes.py` | AES-128 block cipher and key expansion |
| `cse242crypto/modes.py` | PKCS#7 padding, CBC and CTR |
| `cse242crypto/sha256.py`, `mac.py` | SHA-256 and HMAC-SHA256 |
| `cse242crypto/rsa.py` | RSA keys, encryption, CRT decryption and signatures |
| `file_tool.py` | CLI for a local file |
| `tests/`, `benchmarks/`, `docs/` | Validation, performance planning and project documentation |

## Install and test

From the project directory in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe file_tool.py --help
```

## File tool

Run from the repository root in a terminal.

```text
python file_tool.py
python file_tool.py "path/to/file"
python file_tool.py --help
```

With a path, the menu opens with that file selected. Without one, use **1. Select file**. The menu offers AES-CBC encryption and decryption, HMAC computation and verification, SHA-256, RSA key generation and signing and verification, and the all-in-one workflow.

### Demonstration

1. Select a file and choose **10. Run all required operations**. Enter existing hexadecimal keys, or press Enter to generate separate AES-128 and HMAC-SHA256 keys. The default RSA key pair is 2048 bits and is generated when needed.
2. Choose **5. Verify HMAC** and accept the default tag path. Press Enter at the key prompt to reuse the session HMAC key.
3. Choose **9. Verify signature** and accept the default signature path. The session public key verifies the original file.
4. Choose **3. Decrypt file** and accept the default encrypted path. Reuse the session AES key and compare the decrypted copy with the original.
5. Choose **0. Exit**. EOF also exits. Ctrl+C terminates the session with exit code 130.

| Suffix added to the file name | Contents |
| --- | --- |
| `.enc` | 16-byte IV followed by the AES-CBC ciphertext. |
| `.hmac` | Raw 32-byte HMAC-SHA256 tag of the original file. |
| `.sha256` | 64 lowercase hexadecimal SHA-256 characters in ASCII, without a newline. |
| `.sig` | Raw 256-byte RSA-2048 PKCS#1 v1.5 signature of the original file. |
| `.dec` | Recovered bytes, appended to the encrypted artifact name, for example `input.bin.enc.dec`. |

The tool creates new files beside the input and refuses to overwrite existing outputs. If a write fails, it attempts to remove outputs created by that operation and reports any it could not remove. An abrupt process stop can leave partial outputs. Use a fresh input or move previous outputs before repeating an operation. Symmetric key prompts accept 32 hex digits for AES-128 and 64 for HMAC-SHA256. A blank prompt reuses that key if present. Encryption and HMAC computation can generate a key when none is available. Decryption and HMAC verification require the matching key. Entering a different key replaces that session key.

Generated session keys live only in memory and are lost on exit. The tool requires hidden key entry and does not print secret keys or store them in artifacts. Manually supplied AES and HMAC keys can be reused in a later session if you retain them securely. Verify RSA signatures in the session that generated the key pair because RSA key import and export are unavailable. Replacing the session key pair also discards the previous public key.

The HMAC covers the original file bytes. This format is not authenticated encryption, and CBC decryption alone cannot establish that the original data is intact. Use a matching HMAC or signature to verify the recovered data. The CLI reads whole files into memory and is intended for the coursework demonstration.

## Unassigned requirements checklist

| Requirement | Marks | Implementation and verification pending | Ownership |
| --- | ---: | --- | --- |
| C1 | 15 | Extended Euclid, inverse, square-and-multiply, Miller–Rabin, prime generation and CRT | TBD |
| C2 | 20 | GF(2^8), computed S-box, AES-128 key expansion and block encryption/decryption | TBD |
| C3 | 10 | AES-CBC with PKCS#7, and AES-CTR for arbitrary-length input | TBD |
| C4 | 15 | SHA-256 padding and compression, and HMAC built on project SHA-256 | TBD |
| C5 | 20 | 2048-bit RSA using project primes, integer encryption, CRT decryption, SHA-256 signatures with EMSA-PKCS1-v1_5 | TBD |
| Final application | 20 | Encrypt the file with AES-CBC, compute HMAC, hash the file with SHA-256 and sign the hash using RSA | TBD |

Use Python built-in integers, `secrets` or `os.urandom` for randomness, and `struct` for packing. Production cryptographic code excludes external cryptography and number-theory libraries, `hashlib`, `hmac`, `math.gcd`, three-argument `pow`, `random` for keys or primes, copied AES S-box tables, and hard-coded answers. Reference libraries belong in validation code. The project covers local cryptographic operations without networking or key exchange.

Week 13 deliverables include a working demo, test results with vector sources, and an 8–10 page scientific report from abstract through references. Cite any internet-derived code in a comment and in the report. Record AI assistance and be prepared to explain the code.

## Git workflow

Keep `main` stable and tested. Integrate changes through `develop`. Once member names are confirmed, create each personal branch with `git branch feature/<member-name> develop` using a Git-safe member name. Open personal-branch PRs into `develop`, then promote tested versions to `main` via PR.

Once the GitHub repository details are approved, the repository owner can open **Settings → Collaborators → Add people** and invite confirmed teammates by username. In **Settings → Rules → Rulesets** or **Settings → Branches**, protect `main` and `develop` where the repository plan supports it. Require pull requests and reviews, disallow force pushes and deletions, and require the pytest status once a check exists.

See [API contracts](docs/api_contracts.md), [architecture](docs/architecture.md), [testing strategy](docs/testing_strategy.md), [team roster](docs/team_members.md), and [AI usage](docs/ai_usage.md).

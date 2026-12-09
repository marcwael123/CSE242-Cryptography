# CSE242 Cryptography

Alamein International University · Fall 2026 · Python 3.10+ · Four students

This project will implement the CSE242 cryptographic primitives and demonstrate them through a local file tool. Phase 1 provides the package, documented API contracts, test scaffold and CLI argument handling.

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

The CLI accepts an existing file path and reports that processing is pending. Algorithm test slots are skipped until implementations are available.

## Approved team distribution

| Requirement | Marks | Implementation and verification pending | Ownership |
| --- | ---: | --- | --- |
| C1 | 15 | Extended Euclid, inverse, square-and-multiply, Miller–Rabin, prime generation and CRT | [Nadim Sherif](docs/tasks/nadim.md) |
| C2 | 20 | GF(2^8), computed S-box, AES-128 key expansion and block encryption/decryption | [Marc Wael](docs/tasks/marc.md) |
| C3 | 10 | AES-CBC with PKCS#7, and AES-CTR for arbitrary-length input | [Marc Wael](docs/tasks/marc.md) |
| C4 | 15 | SHA-256 padding and compression, and HMAC built on project SHA-256 | [Philopater Helmy](docs/tasks/philopater.md) |
| C5 | 20 | 2048-bit RSA using project primes, integer encryption, CRT decryption, SHA-256 signatures with EMSA-PKCS1-v1_5 | [John George](docs/tasks/john.md) |
| Final application | 20 | Encrypt the file with AES-CBC, compute HMAC, hash the file with SHA-256 and sign the hash using RSA | [Shared, coordinated by Marc](docs/tasks/integration.md) |

Use Python built-in integers, `secrets` or `os.urandom` for randomness, and `struct` for packing. Production cryptographic code excludes external cryptography and number-theory libraries, `hashlib`, `hmac`, `math.gcd`, three-argument `pow`, `random` for keys or primes, copied AES S-box tables, and hard-coded answers. Reference libraries belong in validation code. The project covers local cryptographic operations without networking or key exchange.

Week 13 deliverables include a working demo, test results with vector sources, and an 8–10 page scientific report from abstract through references. Cite any internet-derived code in a comment and in the report. Record AI assistance and be prepared to explain the code.

## Git workflow

Work on the existing personal branches listed in the team roster. Open pull requests into `develop`, obtain a review from at least one other team member, and run all applicable tests before merging. Promote stable, tested versions from `develop` to `main` through pull requests. The current GitHub plan leaves branch protection unavailable for this private repository, so the team applies these checks manually.

Marc, Nadim and Philopater can start their modules independently. John depends on Nadim’s Number Theory and Philopater’s SHA-256 and can test isolated RSA components using mocks or reference implementations inside tests. The shared final file tool follows completion of the cryptographic modules.

See [API contracts](docs/api_contracts.md), [architecture](docs/architecture.md), [testing strategy](docs/testing_strategy.md), [team roster](docs/team_members.md), and [AI usage](docs/ai_usage.md).

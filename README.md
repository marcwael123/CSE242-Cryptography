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

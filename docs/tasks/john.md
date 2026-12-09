# John George

**Assigned requirements:** C5 · 20 marks

**Owned production files:** `cse242crypto/rsa.py`

**Owned test files:** `tests/test_rsa.py`

**Required functions:** `generate_keypair`, `encrypt`, `decrypt`, `sign`, `verify`. See [API contracts](../api_contracts.md).

## Implementation checklist

- [ ] Agree on public and private key representation and CRT fields with the team.
- [ ] Generate 2048-bit keypairs using the project prime generator.
- [ ] Implement integer encryption and CRT decryption.
- [ ] Implement EMSA-PKCS1-v1_5 encoding with SHA-256, signing and verification.
- [ ] Integrate project Number Theory and SHA-256 and record implementation and test results.

## Standards and dependencies

RFC 8017 (RSA primitives and EMSA-PKCS1-v1_5), FIPS 180-4 (SHA-256).

Depends on Nadim’s Number Theory and Philopater’s SHA-256. Use mocks or reference implementations inside tests to develop isolated components in parallel.

## Testing requirements

Use RFC 8017-compatible test fixtures, at least 1,000 applicable random reference cross-checks using reusable keys, integer encrypt/decrypt round trips, and invalid inputs and signatures. Sign with the project and verify using a reference library in tests. Record the methods, sources and results using the [testing strategy](../testing_strategy.md).

## Acceptance criteria

Default keys are 2048-bit. Decryption uses CRT. Valid project signatures verify with the reference and malformed or tampered signatures fail verification. Preserve the public signatures and course library restrictions.

## Deliverables

Owned modules and tests, plus a summary of implementation decisions, vector sources and test results in the pull request or linked project documentation.

## Definition of Done

Applicable tests pass, remaining interface decisions affecting this work are agreed and documented, and another team member reviews the pull request before merge.

## Git workflow

Work on `feature/john-george` and open pull requests into `develop`. Obtain at least one teammate’s review and run applicable tests before merging. See the [project workflow](../../README.md#git-workflow).

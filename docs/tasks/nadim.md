# Nadim Sherif

**Assigned requirements:** C1 · 15 marks

**Owned production files:** `cse242crypto/numtheory.py`

**Owned test files:** `tests/test_numtheory.py`

**Required functions:** `egcd`, `modinv`, `modexp`, `is_probable_prime`, `gen_prime`, `crt`. See [API contracts](../api_contracts.md).

## Implementation checklist

- [ ] Implement extended Euclid and modular inverse.
- [ ] Implement square-and-multiply modular exponentiation.
- [ ] Implement Miller–Rabin and random prime generation using allowed randomness.
- [ ] Implement the Chinese Remainder Theorem.
- [ ] Test edge cases and record implementation and test results.

## Standards and dependencies

CSE242 course brief §§3–4 and 7 (interfaces and validation), RFC 8017 §3 (RSA key parameters as a downstream reference).

Start independently. Share contracts and edge behavior with John for RSA integration.

## Testing requirements

Use independently checked examples, at least 1,000 applicable randomized comparisons, and arithmetic identities where applicable. Cover invalid inputs, missing inverses, small primes and composites, and confirm generated prime lengths and CRT congruences. Record the methods, sources and results using the [testing strategy](../testing_strategy.md).

## Acceptance criteria

Bézout identities and CRT congruences hold, inverse failure raises ValueError, and generated primes meet the requested bit length. Preserve the public signatures and course library restrictions.

## Deliverables

Owned modules and tests, plus a summary of implementation decisions, vector sources and test results in the pull request or linked project documentation.

## Definition of Done

Applicable tests pass, remaining interface decisions affecting this work are agreed and documented, and another team member reviews the pull request before merge.

## Git workflow

Work on `feature/nadim-sherif` and open pull requests into `develop`. Obtain at least one teammate’s review and run applicable tests before merging. See the [project workflow](../../README.md#git-workflow).

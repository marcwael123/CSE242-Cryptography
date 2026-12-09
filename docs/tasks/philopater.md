# Philopater Helmy

**Assigned requirements:** C4 · 15 marks

**Owned production files:** `cse242crypto/sha256.py`, `cse242crypto/mac.py`

**Owned test files:** `tests/test_sha256.py`, `tests/test_mac.py`

**Required functions:** `sha256`, `hmac_sha256`. See [API contracts](../api_contracts.md).

## Implementation checklist

- [ ] Implement SHA-256 padding, message schedule and compression.
- [ ] Implement the 32-byte digest API.
- [ ] Implement HMAC using the project SHA-256.
- [ ] Validate official vectors, record implementation and test results, and coordinate benchmarks.

## Standards and dependencies

FIPS 180-4 (SHA-256), RFC 2104 (HMAC), RFC 4231 (HMAC-SHA256 vectors).

Start independently. HMAC uses the project SHA-256. Supply SHA-256 to John and coordinate performance benchmarking.

## Testing requirements

Use NIST SHA-256 and RFC 4231 known-answer cases and at least 1,000 randomized reference cross-checks for applicable operations. Cover empty input, SHA-256 lengths 55, 56 and 64, and HMAC keys below, at and above block size. Record V3 as inapplicable for these one-way operations. Record the methods, sources and results using the [testing strategy](../testing_strategy.md).

## Acceptance criteria

Both functions return 32-byte outputs matching official vectors and reference checks. HMAC calls the project hash implementation. Preserve the public signatures and course library restrictions.

## Deliverables

Owned modules and tests, plus a summary of implementation decisions, vector sources and test results in the pull request or linked project documentation.

## Definition of Done

Applicable tests pass, remaining interface decisions affecting this work are agreed and documented, and another team member reviews the pull request before merge.

## Git workflow

Work on `feature/philopater-helmy` and open pull requests into `develop`. Obtain at least one teammate’s review and run applicable tests before merging. See the [project workflow](../../README.md#git-workflow).

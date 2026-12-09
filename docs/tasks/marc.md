# Marc Wael

**Assigned requirements:** C2 and C3 · 30 marks

**Owned production files:** `cse242crypto/gf256.py`, `cse242crypto/aes.py`, `cse242crypto/modes.py`

**Owned test files:** `tests/test_gf256.py`, `tests/test_aes.py`, `tests/test_modes.py`

**Required functions:** `gf_mul`, `gf_inv`, `expand_key`, `encrypt_block`, `decrypt_block`, `pkcs7_pad`, `pkcs7_unpad`, `cbc_encrypt`, `cbc_decrypt`, `ctr_crypt`. See [API contracts](../api_contracts.md).

## Implementation checklist

- [ ] Implement AES field multiplication and inversion, including the zero convention.
- [ ] Derive the S-box and inverse S-box from the AES field and affine mapping.
- [ ] Implement AES-128 key expansion and block encryption and decryption.
- [ ] Implement PKCS#7 padding and CBC encryption and decryption.
- [ ] Agree on CTR counter layout, byte order, initial value and overflow behavior before implementing CTR.
- [ ] Record implementation and test results and coordinate integration and code reviews.

## Standards and dependencies

FIPS 197 (AES), NIST SP 800-38A (CBC and CTR), RFC 5652 §6.3 (padding).

Start independently. Build GF256 first, then AES, then the modes. Coordinate the final integration and reviews.

## Testing requirements

Match official AES and mode vectors. Account for wrapper padding when comparing CBC vectors. Cross-check at least 1,000 randomized inputs for applicable operations, round-trip random messages spanning 0–1,000 bytes, and cover empty input, one block and malformed padding. Record the methods, sources and results using the [testing strategy](../testing_strategy.md).

## Acceptance criteria

AES produces eleven 16-byte round keys and passes known-answer vectors. CBC rejects invalid padding. CTR can encrypt and decrypt arbitrary lengths under the agreed counter format. Preserve the public signatures and course library restrictions.

## Deliverables

Owned modules and tests, plus a summary of implementation decisions, vector sources and test results in the pull request or linked project documentation.

## Definition of Done

Applicable tests pass, remaining interface decisions affecting this work are agreed and documented, and another team member reviews the pull request before merge.

## Git workflow

Work on `feature/marc-wael` and open pull requests into `develop`. Obtain at least one teammate’s review and run applicable tests before merging. See the [project workflow](../../README.md#git-workflow).

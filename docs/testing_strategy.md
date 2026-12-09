# Testing strategy

| Method | Planned coverage |
| --- | --- |
| V1 | AES known-answer vectors from FIPS 197 (the course PDF specifies Appendix C), CBC and CTR vectors from NIST SP 800-38A, NIST SHA-256 examples for FIPS 180-4, RFC 4231 HMAC vectors for RFC 2104 HMAC, and RSA behavior against RFC 8017 and interoperable fixtures. Record the exact source and inputs for each vector. |
| V2 | At least 1,000 randomized inputs for reference cross-checks. Record the seed for reproducible test data where appropriate. Verify project RSA signatures with the reference library. |
| V3 | Encrypt/decrypt random messages spanning lengths 0–1,000 bytes with CBC and CTR. For other modules, use applicable identities or sign/verify properties. |
| V4 | Empty and one-block messages, SHA-256 lengths 55, 56 and 64, invalid PKCS#7 padding, and module-specific boundary cases. |

For CBC vectors that already specify complete blocks, account explicitly for the wrapper's required PKCS#7 padding. Track the actual result and source for each vector. Reference implementations belong in test and benchmark paths. The Phase 1 test files expose V1–V4 as skipped slots per module. The CLI tests check help, missing paths and the existing-file status.

# Final file tool

**Assigned requirement:** Final application · 20 marks. Shared by all four members and coordinated by Marc Wael.

**Owned production file:** `file_tool.py`

**Owned test file:** `tests/test_file_tool.py`

**Required functions:** Existing CLI `main(argv=None)` and the module APIs `cbc_encrypt`, `hmac_sha256`, `sha256` and RSA signing with the [documented API](../api_contracts.md).

## Implementation checklist

- [ ] Agree on key and IV inputs, output format, and the files or fields for the digest, tag and signature.
- [ ] Read local file bytes and encrypt with AES-CBC.
- [ ] Compute the file HMAC and SHA-256 digest.
- [ ] Agree on a signing flow that consumes the original message or its digest as appropriate and hashes the file exactly once for signing.
- [ ] Handle file input and output, validate errors, and record integration test results.
- [ ] Prepare the working demo.

## Standards and dependencies

NIST SP 800-38A (CBC), RFC 5652 §6.3 (padding), FIPS 180-4 (SHA-256), RFC 2104 and RFC 4231 (HMAC), and RFC 8017 (RSA signatures).

Integration depends on completed cryptographic modules. The CLI scaffold remains in place until implementation is approved.

## Testing requirements

Check local file handling and error paths. Exercise empty, one-block and multi-block files and random message lengths up to 1,000 bytes. Confirm ciphertext decrypts to the original bytes and validate the HMAC, digest and signature independently using references in tests. Check that tampered artifacts fail verification where applicable.

## Acceptance criteria

The demo accepts a local file and produces the agreed artifacts. The AES-CBC ciphertext, HMAC, digest and RSA signature match their documented contracts, and signature validation demonstrates one message hash in the signing flow.

## Deliverables

Working CLI, integration tests and results, documented artifact format, and a reproducible demo.

## Definition of Done

Every applicable integration test passes. The team can reproduce the demo and a teammate reviews each integration pull request before merge.

## Git workflow

Marc coordinates integration through the existing personal branches. Submit changes to `develop` through reviewed pull requests with passing tests. Promote the stable demo to `main` through a separate pull request.

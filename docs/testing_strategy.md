# Testing strategy and evidence

Run `python -m pytest -ra` after installing `requirements-dev.txt`. The tests use independent reference implementations only in test code. The benchmark scripts use reference implementations for timing comparisons.

| Coursework method | Evidence in the suite |
| --- | --- |
| V1 · Known answers | C1 uses mathematical and textbook-style examples without a cited external vector set. GF256 multiplication, AES substitution tables, key expansion and block operations use FIPS 197. CBC and CTR use SP 800-38A Appendix F. SHA-256 uses the sources listed below. HMAC uses RFC 4231 cases 1, 2, 3, 4, 6 and 7. RSA uses the NIST CAVP 2048-bit SHA-256 signature fixture in `tests/vectors/`. |
| V2 · Independent comparisons | C1 checks 1,000 cases each for GCD, modular exponentiation and modular inverse against Python references, plus one generated 1024-bit prime with PyCryptodome. GF256 compares all 65,536 byte pairs with an independent polynomial implementation. AES compares 1,000 randomized cases per direction with PyCryptodome. CBC, CTR and padding each compare 1,001 inputs. SHA-256 and HMAC each compare 1,000 inputs with standard-library references. The RSA suite exercises 1,000 integer cases and signatures against reference operations with test substitutions, plus a separate real-dependency integration test. |
| V3 · Round trips | CBC and CTR round-trip random messages at every length from 0 to 1,000 bytes. AES round-trips 1,000 blocks. RSA checks 1,000 integer round trips with substituted dependencies and a separate unmocked round trip. C1 exercises arithmetic identities and CRT reconstruction. SHA-256 and HMAC are one-way operations, so encryption/decryption round trips do not apply. |
| V4 · Edge cases | Empty and one-block messages, SHA-256 lengths 55, 56 and 64, malformed PKCS#7 padding, counter overflow, malformed RSA keys and signatures, and invalid types and lengths. The CLI tests cover binary files, modified data and artifacts, unsafe output collisions, malformed inputs, and terminal exit and key-entry behavior. |

## SHA-256 vector provenance

FIPS 180-4 specifies the algorithm. The fixture source for the empty message is the `Len = 0` record in `SHA256ShortMsg.rsp`; its `Msg = 00` field is a placeholder and represents zero message bits. The `abc`, 56-byte message and one-million-`a` expected values match the SHA-256 entries in the RFC 6234 test driver. [NIST CAVP byte-oriented vectors](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip) · [RFC 6234 §8.5](https://www.rfc-editor.org/rfc/rfc6234#section-8.5)

## Mode vectors

The CBC test checks the published blocks unchanged and independently calculates the additional full PKCS#7 block. The CTR vector starts at a nonzero counter, so the test uses that exact initial value with the shared CTR core. Separate comparisons exercise the public API's zero-start convention. [NIST SP 800-38A Appendix F](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf)

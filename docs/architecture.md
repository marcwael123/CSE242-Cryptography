# Architecture

Arrows point from a consumer to a dependency.

```mermaid
flowchart TD
    File["file_tool.py"] --> Modes["modes.py"]
    File --> MAC["mac.py"]
    File --> RSA["rsa.py"]
    File --> SHA["sha256.py"]
    Modes --> AES["aes.py"]
    AES --> GF["gf256.py"]
    MAC --> SHA
    RSA --> SHA
    RSA --> Number["numtheory.py"]
```

GF256, SHA-256 and number theory form the base. Dependencies run from the CLI into the package. The package has no dependency on prompts, paths, or artifact formats.

The CLI keeps the selected file, separate symmetric keys, and RSA key pair in a session. The menu handles prompts and expected input or file errors. File operations handle binary input, IV framing, tag comparison, and exclusive output creation. The Section 5 workflow reads the original bytes once and uses them for CBC, HMAC, digest display or storage, and signing. RSA signs the original message using its internal SHA-256 step.

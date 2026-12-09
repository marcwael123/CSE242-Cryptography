# Architecture

Arrows point from a consumer to a dependency.

```mermaid
flowchart TD
    File["file_tool.py"] --> Modes["modes.py"]
    File --> MAC["mac.py"]
    File --> RSA["rsa.py"]
    Modes --> AES["aes.py"]
    AES --> GF["gf256.py"]
    MAC --> SHA["sha256.py"]
    RSA --> SHA
    RSA --> Number["numtheory.py"]
```

GF256, SHA-256 and number theory form the base. Keep dependencies one-way and keep CLI argument handling and file I/O outside the package. The RSA signing implementation should hash the original message exactly once. If the tool needs to expose the digest separately, decide how to share it with the signing flow while preserving the required message-based signing API.

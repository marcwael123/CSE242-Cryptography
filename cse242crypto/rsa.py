"""RSA operations."""


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[object, object]:
    """Generate and return the public and private RSA keys."""
    raise NotImplementedError


def encrypt(m: int, public: object) -> int:
    """Encrypt an integer message with the public key."""
    raise NotImplementedError


def decrypt(c: int, private: object) -> int:
    """Decrypt an integer ciphertext with the private key using CRT."""
    raise NotImplementedError


def sign(message: bytes, private: object) -> bytes:
    """Sign a message using SHA-256 and EMSA-PKCS1-v1_5."""
    raise NotImplementedError


def verify(message: bytes, signature: bytes, public: object) -> bool:
    """Verify an RSA SHA-256 signature against its message."""
    raise NotImplementedError

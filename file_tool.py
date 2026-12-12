"""Interactive file encryption, hashing and signing for CSE242."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass, field
from getpass import GetPassWarning, getpass
from pathlib import Path
import secrets
import sys
import warnings

from cse242crypto import rsa
from cse242crypto.mac import hmac_sha256
from cse242crypto.modes import cbc_decrypt, cbc_encrypt
from cse242crypto.sha256 import sha256

_BLOCK_SIZE = 16
_HMAC_KEY_SIZE = 32
_EXIT_CHOICE = "0"

_MENU = f"""\n1. Select file
2. Encrypt file (AES-CBC)
3. Decrypt file (AES-CBC)
4. Compute HMAC-SHA256
5. Verify HMAC
6. Compute SHA-256
7. Generate RSA key pair
8. Sign file
9. Verify signature
10. Run all required operations
{_EXIT_CHOICE}. Exit"""


@dataclass
class Session:
    source: Path | None = None
    aes_key: bytes | None = field(default=None, repr=False)
    hmac_key: bytes | None = field(default=None, repr=False)
    public_key: rsa.PublicKey | None = None
    private_key: rsa.PrivateKey | None = field(default=None, repr=False)


def _artifact(source: Path, suffix: str) -> Path:
    return source.with_name(source.name + suffix)


def _write_new_files(artifacts: dict[Path, bytes]) -> None:
    """Write artifacts exclusively and roll back files created by a failed write."""
    created = []
    try:
        with ExitStack() as stack:
            handles = []
            for path, data in artifacts.items():
                handle = stack.enter_context(path.open("xb"))
                created.append(path)
                handles.append((handle, data))
            for handle, data in handles:
                handle.write(data)
    except (OSError, KeyboardInterrupt):
        for path in reversed(created):
            try:
                path.unlink()
            except OSError as exc:
                print(f"Warning: could not clean up output {path}: {exc}", file=sys.stderr)
        raise


def _encrypt(data: bytes, key: bytes) -> bytes:
    iv = secrets.token_bytes(_BLOCK_SIZE)
    return iv + cbc_encrypt(key, iv, data)


def _decrypt(artifact: bytes, key: bytes) -> bytes:
    if len(artifact) < 2 * _BLOCK_SIZE or len(artifact) % _BLOCK_SIZE:
        raise ValueError("Encrypted file must contain a 16-byte IV and complete CBC blocks.")
    iv = artifact[:_BLOCK_SIZE]
    return cbc_decrypt(key, iv, artifact[_BLOCK_SIZE:])


def _verify_hmac(data: bytes, tag: bytes, key: bytes) -> bool:
    return secrets.compare_digest(hmac_sha256(key, data), tag)


def _protect_file(
    source: Path, aes_key: bytes, hmac_key: bytes, private_key: rsa.PrivateKey
) -> tuple[Path, ...]:
    """Produce all Section 5 artifacts from the same original file bytes."""
    data = source.read_bytes()
    artifacts = {
        _artifact(source, ".enc"): _encrypt(data, aes_key),
        _artifact(source, ".hmac"): hmac_sha256(hmac_key, data),
        _artifact(source, ".sha256"): sha256(data).hex().encode("ascii"),
        _artifact(source, ".sig"): rsa.sign(data, private_key),
    }
    _write_new_files(artifacts)
    return tuple(artifacts)


def _validate_path(path: Path) -> Path:
    try:
        path = path.expanduser()
    except RuntimeError as exc:
        raise ValueError(f"could not expand the home directory in path: {path}") from exc
    if not path.is_file():
        raise ValueError(f"expected an existing file: {path}")
    return path


def _prompt_path(label: str, default: Path | None = None) -> Path:
    prompt = f"{label} [{default}]: " if default is not None else f"{label}: "
    value = input(prompt).strip()
    if not value:
        if default is None:
            raise ValueError("Enter a file path.")
        path = default
    else:
        path = Path(value)
    return _validate_path(path)


def _prompt_key(
    name: str, size: int, current: bytes | None, *, generate: bool
) -> bytes:
    if current is not None:
        hint = " (Enter to reuse the session key)"
    elif generate:
        hint = " (Enter to generate a session key)"
    else:
        hint = ""

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            value = getpass(f"{name} key in hex{hint}: ").strip()
    except GetPassWarning as exc:
        raise ValueError("Hidden key input is unavailable. Use a terminal that can hide input.") from exc
    if not value and current is not None:
        return current
    if not value and generate:
        key = secrets.token_bytes(size)
        print(f"Generated {name} key for this session.")
        return key

    try:
        key = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} key must be hexadecimal.") from exc
    if len(key) != size:
        raise ValueError(f"{name} key must contain exactly {size} bytes.")
    return key


def _aes_key(session: Session, *, generate: bool) -> bytes:
    session.aes_key = _prompt_key("AES-128", _BLOCK_SIZE, session.aes_key, generate=generate)
    return session.aes_key


def _hmac_key(session: Session, *, generate: bool) -> bytes:
    session.hmac_key = _prompt_key(
        "HMAC-SHA256", _HMAC_KEY_SIZE, session.hmac_key, generate=generate
    )
    return session.hmac_key


def _generate_rsa_keys(session: Session) -> rsa.PrivateKey:
    print("Generating a 2048-bit RSA key pair...")
    session.public_key, session.private_key = rsa.generate_keypair()
    print("RSA key pair is ready for this session.")
    return session.private_key


def _signing_key(session: Session) -> rsa.PrivateKey:
    if session.private_key is None:
        return _generate_rsa_keys(session)
    return session.private_key


def _save(source: Path, suffix: str, data: bytes) -> None:
    output = _artifact(source, suffix)
    _write_new_files({output: data})
    print(f"Saved {output}")


def _decrypt_selected(session: Session) -> None:
    default = _artifact(session.source, ".enc") if session.source is not None else None
    encrypted = _prompt_path("Encrypted file", default)
    data = _decrypt(encrypted.read_bytes(), _aes_key(session, generate=False))
    _save(encrypted, ".dec", data)


def _verify_signature(session: Session, source: Path, data: bytes) -> None:
    if session.public_key is None:
        raise ValueError("No RSA public key is available in this session.")
    signature = _prompt_path("Signature file", _artifact(source, ".sig")).read_bytes()
    valid = rsa.verify(data, signature, session.public_key)
    print("Signature verified." if valid else "Signature verification failed.")


def _run_operation(choice: str, session: Session) -> None:
    if choice == "1":
        session.source = _prompt_path("File path", session.source)
        return
    if choice == "3":
        _decrypt_selected(session)
        return
    if choice == "7":
        if session.private_key is not None:
            answer = input("Replace the current RSA key pair? [y/N]: ").strip().lower()
            if answer not in ("y", "yes"):
                return
        _generate_rsa_keys(session)
        return

    source = session.source
    if source is None:
        raise ValueError("Select a file first.")
    if choice == "10":
        paths = _protect_file(
            source, _aes_key(session, generate=True), _hmac_key(session, generate=True),
            _signing_key(session),
        )
        for path in paths:
            print(f"Saved {path}")
        return

    data = source.read_bytes()
    if choice == "2":
        _save(source, ".enc", _encrypt(data, _aes_key(session, generate=True)))
    elif choice == "4":
        _save(source, ".hmac", hmac_sha256(_hmac_key(session, generate=True), data))
    elif choice == "5":
        tag = _prompt_path("HMAC file", _artifact(source, ".hmac")).read_bytes()
        valid = _verify_hmac(data, tag, _hmac_key(session, generate=False))
        print("HMAC verified." if valid else "HMAC verification failed.")
    elif choice == "6":
        digest = sha256(data).hex()
        _save(source, ".sha256", digest.encode("ascii"))
        print(f"SHA-256: {digest}")
    elif choice == "8":
        _save(source, ".sig", rsa.sign(data, _signing_key(session)))
    elif choice == "9":
        _verify_signature(session, source, data)


def _run_menu(session: Session) -> int:
    print("Generated keys stay in memory and are lost when the program exits.")
    print("HMAC tags cover the original file bytes.")
    try:
        while True:
            if session.source is not None:
                print(f"Selected file: {session.source}")
            print(_MENU)
            choice = input("Choice: ").strip()
            if choice == _EXIT_CHOICE:
                return 0
            if choice not in {"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}:
                print(f"Invalid choice. Enter a number from 1 to 10, or {_EXIT_CHOICE} to exit.")
                continue
            try:
                _run_operation(choice, session)
            except FileExistsError as exc:
                print(f"Output already exists. Choose a different input or move the output: {exc.filename}")
            except (OSError, ValueError) as exc:
                print(f"Error: {exc}")
    except EOFError:
        print("\nEnd of input. Exiting.")
        return 0
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
        return 130


def main(argv: list[str] | None = None) -> int:
    """Parse an optional starting path and run the interactive menu."""
    parser = argparse.ArgumentParser(description="CSE242 file protection tool")
    parser.add_argument("path", type=Path, nargs="?", help="path to an existing local file")
    args = parser.parse_args(argv)
    path = args.path
    if path is not None:
        try:
            path = _validate_path(path)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    return _run_menu(Session(source=path))


if __name__ == "__main__":
    raise SystemExit(main())

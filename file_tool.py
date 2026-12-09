"""Command-line scaffold for the CSE242 file tool."""

import argparse
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    """Validate the input path and report the status of the file workflow."""
    parser = argparse.ArgumentParser(description="CSE242 file protection scaffold")
    parser.add_argument("path", type=Path, help="path to an existing local file")
    args = parser.parse_args(argv)
    if not args.path.is_file():
        parser.error(f"expected an existing file: {args.path}")
    parser.exit(1, "AES-CBC encryption, HMAC and RSA signing are pending.\n")


if __name__ == "__main__":
    raise SystemExit(main())

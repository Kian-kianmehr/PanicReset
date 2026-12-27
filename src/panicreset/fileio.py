"""Safe file-level operations for the application-managed vault."""

from __future__ import annotations

from pathlib import Path

from panicreset.secureio import atomic_create, secure_read
from panicreset.vault import Vault

MAX_INPUT_BYTES = 256 * 1024 * 1024


def encrypt_file(source: Path, destination: Path, vault: Vault, password: str) -> None:
    """Encrypt a private input file and create a new ciphertext file."""
    plaintext = secure_read(Path(source), max_bytes=MAX_INPUT_BYTES)
    ciphertext = vault.encrypt_bytes(plaintext, password)
    atomic_create(Path(destination), ciphertext)


def decrypt_file(source: Path, destination: Path, vault: Vault, password: str) -> None:
    """Decrypt a private ciphertext file and create a new plaintext file."""
    ciphertext = secure_read(Path(source), max_bytes=MAX_INPUT_BYTES + 64)
    plaintext = vault.decrypt_bytes(ciphertext, password)
    atomic_create(Path(destination), plaintext)

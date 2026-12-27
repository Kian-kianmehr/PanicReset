"""Credential-gated authenticated encryption for application-managed data."""

from __future__ import annotations

from panicreset.auth import Authentication
from panicreset.crypto import decrypt_blob, encrypt_blob


class VaultLockedError(PermissionError):
    """The supplied credential cannot unlock the active vault."""


class Vault:
    """Encrypt and decrypt caller-supplied bytes using the wrapped vault key.

    Callers must encrypt data before writing it to persistent storage. This API
    does not encrypt arbitrary home-directory files or integrate with a login
    manager. The caller must also avoid leaving plaintext temporary files.
    """

    def __init__(self, authentication: Authentication) -> None:
        self.authentication = authentication

    def encrypt_bytes(self, plaintext: bytes, password: str, *, associated_data: bytes = b"") -> bytes:
        key = self.authentication.unlock_vault_key(password)
        if key is None:
            raise VaultLockedError("vault is unavailable")
        return encrypt_blob(plaintext, key, associated_data=associated_data)

    def decrypt_bytes(self, ciphertext: bytes, password: str, *, associated_data: bytes = b"") -> bytes:
        key = self.authentication.unlock_vault_key(password)
        if key is None:
            raise VaultLockedError("vault is unavailable")
        return decrypt_blob(ciphertext, key, associated_data=associated_data)

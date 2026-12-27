import pytest

from panicreset.crypto import VaultAuthenticationError, decrypt_blob, encrypt_blob
from panicreset.vault import Vault, VaultLockedError


def test_vault_round_trip(enrolled_auth):
    vault = Vault(enrolled_auth)
    plaintext = b"sensitive research notes"
    sealed = vault.encrypt_bytes(plaintext, "normal passphrase 2026", associated_data=b"notes/1")
    assert sealed != plaintext
    assert vault.decrypt_bytes(sealed, "normal passphrase 2026", associated_data=b"notes/1") == plaintext


def test_vault_authenticates_ciphertext_and_associated_data(enrolled_auth):
    vault = Vault(enrolled_auth)
    sealed = vault.encrypt_bytes(b"classified", "normal passphrase 2026", associated_data=b"file-a")
    with pytest.raises(VaultAuthenticationError):
        vault.decrypt_bytes(sealed, "normal passphrase 2026", associated_data=b"file-b")
    tampered = sealed[:-1] + bytes([sealed[-1] ^ 1])
    with pytest.raises(VaultAuthenticationError):
        vault.decrypt_bytes(tampered, "normal passphrase 2026", associated_data=b"file-a")


def test_emergency_state_revokes_vault_access(enrolled_auth):
    vault = Vault(enrolled_auth)
    sealed = vault.encrypt_bytes(b"previously protected data", "normal passphrase 2026")
    assert enrolled_auth.authenticate("duress passphrase 2026") is True
    with pytest.raises(VaultLockedError):
        vault.decrypt_bytes(sealed, "normal passphrase 2026")
    with pytest.raises(VaultLockedError):
        vault.encrypt_bytes(b"new data", "normal passphrase 2026")


def test_invalid_credential_cannot_unlock_vault(enrolled_auth):
    with pytest.raises(VaultLockedError):
        Vault(enrolled_auth).decrypt_bytes(b"not ciphertext", "incorrect passphrase 2026")


def test_ciphertext_format_rejects_truncated_blob():
    with pytest.raises(VaultAuthenticationError):
        decrypt_blob(b"PRV1short", b"x" * 32)
    with pytest.raises(VaultAuthenticationError):
        decrypt_blob(b"BAD!" + b"x" * 64, b"x" * 32)


def test_encrypt_blob_uses_authenticated_encryption():
    key = b"k" * 32
    ciphertext = encrypt_blob(b"payload", key)
    assert decrypt_blob(ciphertext, key) == b"payload"

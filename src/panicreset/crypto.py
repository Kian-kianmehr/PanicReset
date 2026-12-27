"""Authenticated encryption primitives for the application-managed vault."""

from __future__ import annotations

import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"PRV1"
KEY_SIZE = 32
NONCE_SIZE = 12
WRAP_AAD = b"panicreset:v1:wrapped-vault-key"


class VaultAuthenticationError(ValueError):
    """Ciphertext could not be authenticated with the supplied vault key."""


def derive_wrapping_key(
    password: str,
    salt: bytes,
    *,
    time_cost: int = 3,
    memory_cost: int = 65_536,
    parallelism: int = 1,
) -> bytes:
    if len(salt) != 16:
        raise ValueError("Argon2id salt must be 16 bytes")
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def wrap_vault_key(password: str, vault_key: bytes, salt: bytes, nonce: bytes, **kdf: int) -> bytes:
    if len(vault_key) != KEY_SIZE or len(nonce) != NONCE_SIZE:
        raise ValueError("invalid vault key or nonce size")
    wrapping_key = derive_wrapping_key(password, salt, **kdf)
    return AESGCM(wrapping_key).encrypt(nonce, vault_key, WRAP_AAD)


def unwrap_vault_key(password: str, wrapped_key: bytes, salt: bytes, nonce: bytes, **kdf: int) -> bytes:
    wrapping_key = derive_wrapping_key(password, salt, **kdf)
    try:
        key = AESGCM(wrapping_key).decrypt(nonce, wrapped_key, WRAP_AAD)
    except InvalidTag as error:
        raise VaultAuthenticationError("vault key could not be unwrapped") from error
    if len(key) != KEY_SIZE:
        raise VaultAuthenticationError("invalid unwrapped vault key")
    return key


def encrypt_blob(plaintext: bytes, key: bytes, *, associated_data: bytes = b"") -> bytes:
    if len(key) != KEY_SIZE:
        raise ValueError("vault key must be 256 bits")
    nonce = os.urandom(NONCE_SIZE)
    header = MAGIC + nonce
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header + associated_data)
    return header + ciphertext


def decrypt_blob(blob: bytes, key: bytes, *, associated_data: bytes = b"") -> bytes:
    if len(key) != KEY_SIZE or len(blob) < len(MAGIC) + NONCE_SIZE + 16:
        raise VaultAuthenticationError("invalid encrypted object")
    if blob[: len(MAGIC)] != MAGIC:
        raise VaultAuthenticationError("unknown encrypted object format")
    nonce_start = len(MAGIC)
    nonce = blob[nonce_start : nonce_start + NONCE_SIZE]
    header = blob[: nonce_start + NONCE_SIZE]
    try:
        return AESGCM(key).decrypt(nonce, blob[len(header) :], header + associated_data)
    except InvalidTag as error:
        raise VaultAuthenticationError("encrypted object authentication failed") from error

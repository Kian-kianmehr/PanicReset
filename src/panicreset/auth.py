"""Credential enrollment, Argon2id verification and emergency-state transitions."""

from __future__ import annotations

import base64
import binascii
import json
import math
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher, extract_parameters
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type

from panicreset.crypto import (
    KEY_SIZE,
    NONCE_SIZE,
    VaultAuthenticationError,
    unwrap_vault_key,
    wrap_vault_key,
)
from panicreset.secureio import UnsafePathError, atomic_write, exclusive_lock, secure_read
from panicreset.state import AuthResult, EmergencyState

MIN_PASSWORD_LENGTH = 12
CONFIG_VERSION = 2
MAX_FAILURES = 1_000_000


class ConfigurationError(ValueError):
    """Credential configuration is missing, malformed or unsafe."""


@dataclass(frozen=True, slots=True)
class _Record:
    normal_hash: str
    duress_hash: str
    wrap_salt: bytes | None
    wrap_nonce: bytes | None
    wrapped_key: bytes | None
    state: EmergencyState
    failures: int
    blocked_until: float
    kdf_time_cost: int = 3
    kdf_memory_cost: int = 65_536
    kdf_parallelism: int = 1


def _b64encode(value: bytes | None) -> str | None:
    return base64.b64encode(value).decode("ascii") if value is not None else None


def _b64decode(value: Any, *, length: int | None = None) -> bytes | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigurationError("invalid credential configuration")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ConfigurationError("invalid credential configuration") from error
    if length is not None and len(decoded) != length:
        raise ConfigurationError("invalid credential configuration")
    return decoded


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError("duplicate configuration key")
        result[key] = value
    return result


class Authentication:
    """Manage two credentials and a random, password-wrapped vault key.

    A duress authentication atomically sets the emergency state and removes the
    wrapped vault key from the active configuration. This is logical key
    revocation for this application, not a claim of forensic secure erasure.
    """

    def __init__(
        self,
        storage_path: Path,
        *,
        lock_path: Path | None = None,
        hasher: PasswordHasher | None = None,
        kdf_time_cost: int = 3,
        kdf_memory_cost: int = 65_536,
        kdf_parallelism: int = 1,
        clock: Any = time.time,
        sleeper: Any = time.sleep,
    ) -> None:
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (
            kdf_time_cost, kdf_memory_cost, kdf_parallelism
        )):
            raise ValueError("key-derivation parameters must be integers")
        if not (
            1 <= kdf_time_cost <= 10
            and 1_024 <= kdf_memory_cost <= 262_144
            and 1 <= kdf_parallelism <= 8
        ):
            raise ValueError("key-derivation parameters are outside supported bounds")

        self.storage_path = Path(storage_path)
        self.lock_path = Path(lock_path) if lock_path else self.storage_path.with_name(".credentials.lock")
        self.hasher = hasher or PasswordHasher(
            time_cost=3,
            memory_cost=65_536,
            parallelism=1,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )
        self.kdf_time_cost = kdf_time_cost
        self.kdf_memory_cost = kdf_memory_cost
        self.kdf_parallelism = kdf_parallelism
        self.clock = clock
        self.sleeper = sleeper

    def setup(self, normal_password: str, duress_password: str) -> None:
        """Enroll distinct credentials and create a fresh wrapped vault key."""
        self._validate_new_passwords(normal_password, duress_password)
        # Setup is intentionally never an overwrite operation: recovery data may exist.
        with exclusive_lock(self.lock_path):
            try:
                secure_read(self.storage_path, max_bytes=65_536)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError("PanicReset is already configured")

            vault_key = secrets.token_bytes(KEY_SIZE)
            salt = secrets.token_bytes(16)
            nonce = secrets.token_bytes(NONCE_SIZE)
            wrapped_key = wrap_vault_key(
                normal_password,
                vault_key,
                salt,
                nonce,
                time_cost=self.kdf_time_cost,
                memory_cost=self.kdf_memory_cost,
                parallelism=self.kdf_parallelism,
            )
            record = _Record(
                normal_hash=self.hasher.hash(normal_password),
                duress_hash=self.hasher.hash(duress_password),
                wrap_salt=salt,
                wrap_nonce=nonce,
                wrapped_key=wrapped_key,
                state=EmergencyState.READY,
                kdf_time_cost=self.kdf_time_cost,
                kdf_memory_cost=self.kdf_memory_cost,
                kdf_parallelism=self.kdf_parallelism,
                failures=0,
                blocked_until=0.0,
            )
            atomic_write(self.storage_path, self._serialize(record))

    def setup_password(self, password: str) -> None:
        """Reject the former single-password setup API rather than create a weak profile."""
        raise ValueError("enrollment requires separate normal and duress credentials")

    @staticmethod
    def _validate_new_passwords(normal_password: str, duress_password: str) -> None:
        if not isinstance(normal_password, str) or not isinstance(duress_password, str):
            raise ValueError("passwords must be text")
        if len(normal_password) < MIN_PASSWORD_LENGTH or len(duress_password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"passwords must be at least {MIN_PASSWORD_LENGTH} characters")
        if normal_password == duress_password:
            raise ValueError("normal and duress credentials must be different")

    def authenticate(self, password: str) -> bool:
        """Return the same accepted/rejected result for normal and duress credentials."""
        result = self._authenticate_result(password)
        return result in (AuthResult.AUTHENTICATED, AuthResult.EMERGENCY)

    def _authenticate_result(self, password: str) -> AuthResult:
        """Internal result used by the vault; the CLI does not disclose credential role."""
        delay = 0.0
        try:
            with exclusive_lock(self.lock_path):
                record = self._load_record()
                result, delay = self._authenticate_locked(record, password)
        except (OSError, ConfigurationError, TypeError, ValueError):
            return AuthResult.UNAVAILABLE
        if delay > 0:
            # Never hold the credential lock while applying attacker-controlled backoff.
            self.sleeper(delay)
        return result

    def unlock_vault_key(self, password: str) -> bytes | None:
        """Return the vault key only after a normal authentication in READY state."""
        delay = 0.0
        key: bytes | None = None
        try:
            with exclusive_lock(self.lock_path):
                record = self._load_record()
                result, delay = self._authenticate_locked(record, password)
                if result is AuthResult.AUTHENTICATED:
                    if record.wrap_salt is None or record.wrap_nonce is None or record.wrapped_key is None:
                        return None
                    key = unwrap_vault_key(
                        password,
                        record.wrapped_key,
                        record.wrap_salt,
                        record.wrap_nonce,
                        time_cost=record.kdf_time_cost,
                        memory_cost=record.kdf_memory_cost,
                        parallelism=record.kdf_parallelism,
                    )
        except (OSError, ConfigurationError, TypeError, ValueError, VaultAuthenticationError):
            return None
        if delay > 0:
            self.sleeper(delay)
        return key

    def verify_password(self, password: str) -> bool:
        """Compatibility helper: both normal and duress credentials are accepted."""
        return self.authenticate(password)

    def change_password(self, old_password: str, new_password: str) -> bool:
        """Change the normal credential without changing the duress credential."""
        if not isinstance(new_password, str) or len(new_password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
        delay = 0.0
        changed_password = False
        try:
            with exclusive_lock(self.lock_path):
                record = self._load_record()
                result, delay = self._authenticate_locked(record, old_password)
                if result is AuthResult.AUTHENTICATED:
                    if new_password == old_password:
                        raise ValueError("new password must differ from the current password")
                    duress_matches = self._verify_both_hash(record.duress_hash, new_password)
                    if duress_matches:
                        raise ValueError("new normal password must differ from the duress password")
                    if record.wrap_salt is None or record.wrap_nonce is None or record.wrapped_key is None:
                        return False
                    key = unwrap_vault_key(
                        old_password,
                        record.wrapped_key,
                        record.wrap_salt,
                        record.wrap_nonce,
                        time_cost=record.kdf_time_cost,
                        memory_cost=record.kdf_memory_cost,
                        parallelism=record.kdf_parallelism,
                    )
                    salt = secrets.token_bytes(16)
                    nonce = secrets.token_bytes(NONCE_SIZE)
                    wrapped_key = wrap_vault_key(
                        new_password,
                        key,
                        salt,
                        nonce,
                        time_cost=record.kdf_time_cost,
                        memory_cost=record.kdf_memory_cost,
                        parallelism=record.kdf_parallelism,
                    )
                    changed = _Record(
                        normal_hash=self.hasher.hash(new_password),
                        duress_hash=record.duress_hash,
                        wrap_salt=salt,
                        wrap_nonce=nonce,
                        wrapped_key=wrapped_key,
                        state=record.state,
                        kdf_time_cost=record.kdf_time_cost,
                        kdf_memory_cost=record.kdf_memory_cost,
                        kdf_parallelism=record.kdf_parallelism,
                        failures=0,
                        blocked_until=0.0,
                    )
                    atomic_write(self.storage_path, self._serialize(changed))
                    changed_password = True
        except (OSError, ConfigurationError, VaultAuthenticationError):
            return False
        if delay > 0:
            self.sleeper(delay)
        return changed_password

    def is_configured(self) -> bool:
        try:
            self._load_record()
            return True
        except (OSError, ConfigurationError, ValueError):
            return False

    def _authenticate_locked(self, record: _Record, password: str) -> tuple[AuthResult, float]:
        normal_ok, duress_ok = self._verify_both(record, password)
        if duress_ok:
            if record.state is EmergencyState.READY:
                self._activate_emergency(record)
            return AuthResult.EMERGENCY, 0.0
        if normal_ok:
            if record.state is EmergencyState.ACTIVE:
                return AuthResult.LOCKED, 0.0
            # A correct credential clears accumulated invalid-attempt backoff.
            if record.failures or record.blocked_until:
                reset = _Record(
                    record.normal_hash,
                    record.duress_hash,
                    record.wrap_salt,
                    record.wrap_nonce,
                    record.wrapped_key,
                    record.state,
                    0,
                    0.0,
                    record.kdf_time_cost,
                    record.kdf_memory_cost,
                    record.kdf_parallelism,
                )
                atomic_write(self.storage_path, self._serialize(reset))
            return AuthResult.AUTHENTICATED, 0.0

        now = float(self.clock())
        failures = min(record.failures + 1, MAX_FAILURES)
        delay = min(300.0, 2.0 ** max(0, failures - 5)) if failures >= 5 else 0.0
        blocked_until = max(record.blocked_until, now) + delay
        wait = min(max(0.0, blocked_until - now), 300.0)
        failed = _Record(
            record.normal_hash,
            record.duress_hash,
            record.wrap_salt,
            record.wrap_nonce,
            record.wrapped_key,
            record.state,
            failures,
            blocked_until,
            record.kdf_time_cost,
            record.kdf_memory_cost,
            record.kdf_parallelism,
        )
        atomic_write(self.storage_path, self._serialize(failed))
        result = AuthResult.LOCKED if delay > 0 else AuthResult.REJECTED
        return result, wait

    def _activate_emergency(self, record: _Record) -> None:
        active = _Record(
            normal_hash=record.normal_hash,
            duress_hash=record.duress_hash,
            wrap_salt=None,
            wrap_nonce=None,
            wrapped_key=None,
            state=EmergencyState.ACTIVE,
            failures=0,
            kdf_time_cost=record.kdf_time_cost,
            kdf_memory_cost=record.kdf_memory_cost,
            kdf_parallelism=record.kdf_parallelism,
            blocked_until=0.0,
        )
        atomic_write(self.storage_path, self._serialize(active))

    def _verify_both(self, record: _Record, password: str) -> tuple[bool, bool]:
        normal_ok = self._verify_both_hash(record.normal_hash, password)
        duress_ok = self._verify_both_hash(record.duress_hash, password)
        return normal_ok, duress_ok

    def _verify_both_hash(self, encoded_hash: str, password: str) -> bool:
        try:
            return bool(self.hasher.verify(encoded_hash, password))
        except (VerificationError, InvalidHashError, TypeError, ValueError):
            return False

    def _load_record(self) -> _Record:
        try:
            raw = secure_read(self.storage_path, max_bytes=65_536)
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        except FileNotFoundError as error:
            raise ConfigurationError("credentials are not configured") from error
        except (UnicodeError, json.JSONDecodeError, UnsafePathError) as error:
            raise ConfigurationError("credential configuration is unavailable") from error

        legacy_required = {
            "version",
            "normal_hash",
            "duress_hash",
            "wrap_salt",
            "wrap_nonce",
            "wrapped_key",
            "state",
            "failures",
            "blocked_until",
        }
        current_required = legacy_required | {
            "kdf_time_cost",
            "kdf_memory_cost",
            "kdf_parallelism",
        }
        version = data.get("version") if isinstance(data, dict) else None
        if (
            not isinstance(data, dict)
            or isinstance(version, bool)
            or (version == 1 and set(data) != legacy_required)
            or (version == CONFIG_VERSION and set(data) != current_required)
            or version not in (1, CONFIG_VERSION)
        ):
            raise ConfigurationError("unsupported or malformed credential configuration")
        normal_hash = data["normal_hash"]
        duress_hash = data["duress_hash"]
        if not isinstance(normal_hash, str) or not normal_hash.startswith("$argon2id$"):
            raise ConfigurationError("invalid normal credential hash")
        if not isinstance(duress_hash, str) or not duress_hash.startswith("$argon2id$"):
            raise ConfigurationError("invalid duress credential hash")
        for encoded_hash in (normal_hash, duress_hash):
            try:
                parameters = extract_parameters(encoded_hash)
            except (InvalidHashError, ValueError) as error:
                raise ConfigurationError("invalid credential hash parameters") from error
            # Bound resource use when loading a corrupted or tampered local configuration.
            if (
                parameters.type is not Type.ID
                or parameters.memory_cost > 262_144
                or parameters.time_cost > 10
                or parameters.parallelism > 8
                or parameters.memory_cost < 1_024
                or parameters.time_cost < 1
                or parameters.parallelism < 1
            ):
                raise ConfigurationError("credential hash parameters exceed safe bounds")
        try:
            state = EmergencyState(data["state"])
        except (TypeError, ValueError) as error:
            raise ConfigurationError("invalid emergency state") from error
        failures = data["failures"]
        blocked_until = data["blocked_until"]
        if isinstance(failures, bool) or not isinstance(failures, int) or not 0 <= failures <= MAX_FAILURES:
            raise ConfigurationError("invalid rate-limit state")
        if isinstance(blocked_until, bool) or not isinstance(blocked_until, (int, float)):
            raise ConfigurationError("invalid rate-limit state")
        if not math.isfinite(float(blocked_until)) or blocked_until < 0:
            raise ConfigurationError("invalid rate-limit state")

        kdf_values = (
            data.get("kdf_time_cost", 3),
            data.get("kdf_memory_cost", 65_536),
            data.get("kdf_parallelism", 1),
        )
        if any(isinstance(value, bool) or not isinstance(value, int) for value in kdf_values):
            raise ConfigurationError("invalid key-derivation parameters")
        kdf_time_cost, kdf_memory_cost, kdf_parallelism = kdf_values
        if not (
            1 <= kdf_time_cost <= 10
            and 1_024 <= kdf_memory_cost <= 262_144
            and 1 <= kdf_parallelism <= 8
        ):
            raise ConfigurationError("key-derivation parameters exceed safe bounds")

        salt = _b64decode(data["wrap_salt"], length=16)
        nonce = _b64decode(data["wrap_nonce"], length=NONCE_SIZE)
        wrapped_key = _b64decode(data["wrapped_key"], length=KEY_SIZE + 16)
        if state is EmergencyState.READY and (salt is None or nonce is None or wrapped_key is None):
            raise ConfigurationError("missing vault key envelope")
        if state is EmergencyState.ACTIVE and any(value is not None for value in (salt, nonce, wrapped_key)):
            raise ConfigurationError("emergency state must not retain an active key envelope")
        return _Record(
            normal_hash=normal_hash,
            duress_hash=duress_hash,
            wrap_salt=salt,
            wrap_nonce=nonce,
            wrapped_key=wrapped_key,
            state=state,
            failures=failures,
            kdf_time_cost=kdf_time_cost,
            kdf_memory_cost=kdf_memory_cost,
            kdf_parallelism=kdf_parallelism,
            blocked_until=float(blocked_until),
        )

    @staticmethod
    def _serialize(record: _Record) -> bytes:
        payload = {
            "version": CONFIG_VERSION,
            "normal_hash": record.normal_hash,
            "duress_hash": record.duress_hash,
            "wrap_salt": _b64encode(record.wrap_salt),
            "wrap_nonce": _b64encode(record.wrap_nonce),
            "wrapped_key": _b64encode(record.wrapped_key),
            "kdf_time_cost": record.kdf_time_cost,
            "kdf_memory_cost": record.kdf_memory_cost,
            "kdf_parallelism": record.kdf_parallelism,
            "state": record.state.value,
            "failures": record.failures,
            "blocked_until": record.blocked_until,
        }
        return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

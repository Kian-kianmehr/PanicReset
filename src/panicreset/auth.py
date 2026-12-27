"""Password hashing and verification for the local configuration."""

import os
import tempfile
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError


class Authentication:
    """Store an Argon2id password hash in a user-owned file."""

    def __init__(self, storage_path: Path):
        self.hasher = PasswordHasher()
        self.storage_path = Path(storage_path)

    def setup_password(self, password: str) -> None:
        if not password:
            raise ValueError("Password cannot be empty.")
        if self.storage_path.is_symlink():
            raise OSError("Refusing to replace a symbolic-link password file.")

        hashed_password = self.hasher.hash(password)
        self.storage_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.storage_path.parent, 0o700)
        fd, temp_path = tempfile.mkstemp(dir=self.storage_path.parent, prefix=".panicreset-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(hashed_password + "\\n")
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, self.storage_path)
            dir_fd = os.open(self.storage_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except Exception:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass
            raise

    def verify_password(self, password: str) -> bool:
        try:
            if self.storage_path.is_symlink() or not self.storage_path.is_file():
                return False
            hashed_password = self.storage_path.read_text(encoding="utf-8").strip()
            if not hashed_password:
                return False
            return self.hasher.verify(hashed_password, password)
        except (OSError, UnicodeError, VerificationError, InvalidHashError, TypeError):
            return False

    def change_password(self, old_password: str, new_password: str) -> bool:
        if not new_password:
            raise ValueError("Password cannot be empty.")
        if not self.verify_password(old_password):
            return False
        self.setup_password(new_password)
        return True

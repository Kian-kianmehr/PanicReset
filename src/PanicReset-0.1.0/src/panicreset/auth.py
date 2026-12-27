import os
import tempfile
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError


class Authentication:
    def __init__(self, storage_path: Path):
        self.hasher = PasswordHasher()
        self.storage_path = Path(storage_path)

    def setup_password(self, password: str) -> None:
        if not password:
            raise ValueError("Password cannot be empty.")

        hashed_password = self.hasher.hash(password)

        self.storage_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        fd, temp_path = tempfile.mkstemp(
            dir=self.storage_path.parent,
            prefix=".panicreset-"
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(hashed_password)
                file.flush()
                os.fsync(file.fileno())

            os.replace(temp_path, self.storage_path)

        except Exception:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass
            raise

    def verify_password(self, password: str) -> bool:
        if not self.storage_path.exists():
            return False

        hashed_password = self.storage_path.read_text(
            encoding="utf-8"
        ).strip()

        if not hashed_password:
            return False

        try:
            return self.hasher.verify(
                hashed_password,
                password
            )
        except VerificationError:
            return False

    def change_password(
        self,
        old_password: str,
        new_password: str
    ) -> bool:

        if not self.verify_password(old_password):
            return False

        self.setup_password(new_password)
        return True
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from argon2.low_level import Type

from panicreset.auth import Authentication


@pytest.fixture
def auth_factory(tmp_path: Path):
    def factory(path: Path | None = None, **kwargs) -> Authentication:
        kwargs.setdefault("sleeper", lambda _seconds: None)
        kwargs.setdefault("kdf_time_cost", 1)
        kwargs.setdefault("kdf_memory_cost", 1024)
        kwargs.setdefault("kdf_parallelism", 1)
        storage = path or (tmp_path / "private" / "credentials.json")
        return Authentication(
            storage,
            hasher=PasswordHasher(
                time_cost=1,
                memory_cost=1024,
                parallelism=1,
                hash_len=32,
                salt_len=16,
                type=Type.ID,
            ),
            **kwargs,
        )
    return factory


@pytest.fixture
def enrolled_auth(auth_factory):
    auth = auth_factory()
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    return auth

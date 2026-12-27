import json
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from argon2.low_level import Type

from panicreset.auth import Authentication
from panicreset.secureio import secure_read


def make_auth(path: Path) -> Authentication:
    return Authentication(
        path,
        hasher=PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID),
        kdf_time_cost=1,
        kdf_memory_cost=1024,
        sleeper=lambda _seconds: None,
    )


def test_empty_password_is_rejected(tmp_path: Path):
    auth = make_auth(tmp_path / "private" / "credentials.json")
    with pytest.raises(ValueError):
        auth.setup("", "duress passphrase 2026")
    assert not auth.storage_path.exists()


def test_credential_file_and_directory_permissions_are_restrictive(tmp_path: Path):
    path = tmp_path / "private" / "credentials.json"
    make_auth(path).setup("normal passphrase 2026", "duress passphrase 2026")
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_corrupt_config_fails_closed(tmp_path: Path):
    path = tmp_path / "private" / "credentials.json"
    auth = make_auth(path)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    record = json.loads(secure_read(path))
    record["version"] = 999
    from panicreset.secureio import atomic_write

    atomic_write(path, json.dumps(record).encode())
    assert auth.authenticate("normal passphrase 2026") is False


def test_symlink_credentials_are_rejected(tmp_path: Path):
    target = tmp_path / "target"
    target.write_text("not a credential record")
    link = tmp_path / "private" / "credentials.json"
    link.parent.mkdir(mode=0o700)
    link.symlink_to(target)
    auth = make_auth(link)
    assert auth.authenticate("normal passphrase 2026") is False
    with pytest.raises(OSError):
        auth.setup("normal passphrase 2026", "duress passphrase 2026")
    assert target.read_text() == "not a credential record"

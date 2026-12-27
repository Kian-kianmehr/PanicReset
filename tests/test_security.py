from pathlib import Path

import pytest

from panicreset.auth import Authentication


def test_empty_password_is_rejected(tmp_path: Path):
    auth = Authentication(tmp_path / "password.hash")
    with pytest.raises(ValueError):
        auth.setup_password("")
    assert not (tmp_path / "password.hash").exists()


def test_hash_file_permissions_are_restrictive(tmp_path: Path):
    path = tmp_path / "nested" / "password.hash"
    Authentication(path).setup_password("correct horse battery")
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_corrupt_hash_fails_closed(tmp_path: Path):
    path = tmp_path / "password.hash"
    path.write_text("not-an-argon2-hash", encoding="utf-8")
    assert Authentication(path).verify_password("anything") is False


def test_symlink_hash_is_rejected(tmp_path: Path):
    target = tmp_path / "target"
    target.write_text("not a hash", encoding="utf-8")
    link = tmp_path / "password.hash"
    link.symlink_to(target)
    assert Authentication(link).verify_password("anything") is False
    with pytest.raises(OSError):
        Authentication(link).setup_password("secret")

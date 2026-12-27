from pathlib import Path

from panicreset.auth import Authentication


def test_password_hash_is_stored(tmp_path: Path):
    auth = Authentication(tmp_path / "password.hash")

    auth.setup_password("TestPassword123")

    stored_hash = (tmp_path / "password.hash").read_text()

    assert stored_hash != "TestPassword123"
    assert stored_hash.startswith("$argon2")


def test_correct_password(tmp_path: Path):
    auth = Authentication(tmp_path / "password.hash")

    auth.setup_password("TestPassword123")

    assert auth.verify_password("TestPassword123") is True


def test_incorrect_password(tmp_path: Path):
    auth = Authentication(tmp_path / "password.hash")

    auth.setup_password("TestPassword123")

    assert auth.verify_password("WrongPassword") is False


def test_change_password(tmp_path: Path):
    auth = Authentication(tmp_path / "password.hash")

    auth.setup_password("OldPassword123")

    result = auth.change_password(
        "OldPassword123",
        "NewPassword123"
    )

    assert result is True
    assert auth.verify_password("NewPassword123") is True
    assert auth.verify_password("OldPassword123") is False


def test_change_password_with_wrong_old_password(tmp_path: Path):
    auth = Authentication(tmp_path / "password.hash")

    auth.setup_password("OldPassword123")

    result = auth.change_password(
        "WrongPassword",
        "NewPassword123"
    )

    assert result is False
    assert auth.verify_password("OldPassword123") is True
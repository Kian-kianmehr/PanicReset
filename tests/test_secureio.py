import os

import pytest

from panicreset.secureio import UnsafePathError, atomic_write, secure_read


def test_private_file_and_directory_modes(tmp_path):
    path = tmp_path / "state" / "credentials.json"
    atomic_write(path, b"secret")
    assert secure_read(path) == b"secret"
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_final_symlink_is_rejected_for_read_and_write(tmp_path):
    target = tmp_path / "target"
    target.write_text("secret")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError):
        secure_read(link)
    with pytest.raises(UnsafePathError):
        atomic_write(link, b"replacement")
    assert target.read_text() == "secret"


def test_parent_symlink_is_rejected(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        atomic_write(link / "state.json", b"secret")


def test_interrupted_atomic_replace_preserves_previous_file(tmp_path, monkeypatch):
    import panicreset.secureio as secureio

    path = tmp_path / "credentials.json"
    atomic_write(path, b"old state")

    def fail_replace(*args, **kwargs):
        raise OSError("simulated power loss before rename")

    monkeypatch.setattr(secureio.os, "replace", fail_replace)
    with pytest.raises(OSError):
        atomic_write(path, b"new state")
    assert secure_read(path) == b"old state"
    assert not list(tmp_path.glob(".panicreset-*.tmp"))


def test_secure_read_rejects_permissive_mode(tmp_path):
    path = tmp_path / "credentials.json"
    atomic_write(path, b"data")
    os.chmod(path, 0o644)
    with pytest.raises(UnsafePathError):
        secure_read(path)



def test_atomic_write_rejects_hard_linked_existing_file(tmp_path):
    original = tmp_path / "credentials.json"
    second_name = tmp_path / "old-credentials-copy"
    atomic_write(original, b"old credential envelope")
    os.link(original, second_name)

    with pytest.raises(UnsafePathError):
        atomic_write(original, b"emergency state without key")

    assert original.read_bytes() == b"old credential envelope"
    assert second_name.read_bytes() == b"old credential envelope"


def test_atomic_create_never_overwrites_existing_file(tmp_path):
    from panicreset.secureio import atomic_create

    path = tmp_path / "output.bin"
    atomic_create(path, b"first")
    with pytest.raises(FileExistsError):
        atomic_create(path, b"second")
    assert path.read_bytes() == b"first"
    assert path.stat().st_mode & 0o777 == 0o600


def test_atomic_create_removes_temporary_file_on_collision(tmp_path):
    from panicreset.secureio import atomic_create

    path = tmp_path / "output.bin"
    path.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        atomic_create(path, b"new")
    assert path.read_bytes() == b"existing"
    assert not list(tmp_path.glob(".panicreset-*.tmp"))

from pathlib import Path

from panicreset import main as cli


def _configure_paths(monkeypatch, tmp_path: Path):
    credentials = tmp_path / "config" / "credentials.json"
    lock = tmp_path / "config" / ".credentials.lock"
    monkeypatch.setattr(cli, "CREDENTIALS_FILE", credentials)
    monkeypatch.setattr(cli, "LOCK_FILE", lock)
    monkeypatch.setattr(cli, "get_logger", lambda: type("Logger", (), {"info": lambda self, event: None})())
    return credentials


def test_status_not_configured(monkeypatch, tmp_path, capsys):
    _configure_paths(monkeypatch, tmp_path)
    assert cli.status() == 0
    assert "Not configured" in capsys.readouterr().out


def test_setup_requires_four_confirmed_entries(monkeypatch, tmp_path, capsys):
    credentials = _configure_paths(monkeypatch, tmp_path)
    passwords = iter([
        "normal passphrase 2026", "normal passphrase 2026",
        "duress passphrase 2026", "duress passphrase 2026",
    ])
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: next(passwords))
    assert cli.setup() == 0
    assert credentials.exists()
    assert "No PAM" in capsys.readouterr().out


def test_verify_uses_same_message_for_both_accepted_credentials(monkeypatch, tmp_path, capsys):
    credentials = _configure_paths(monkeypatch, tmp_path)
    auth = cli.Authentication(credentials, lock_path=tmp_path / "config" / ".credentials.lock", kdf_memory_cost=1024, kdf_time_cost=1)
    from argon2 import PasswordHasher
    from argon2.low_level import Type
    auth.hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    monkeypatch.setattr(cli, "get_authentication", lambda: auth)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "duress passphrase 2026")
    assert cli.verify() == 0
    assert "Authentication successful" in capsys.readouterr().out


def test_help_and_version(capsys):
    for args in (["--help"], ["--version"]):
        try:
            cli.main(list(args))
        except SystemExit as error:
            assert error.code == 0
        else:
            raise AssertionError(f"{args} did not exit")
        output = capsys.readouterr().out
        assert ("usage:" in output) if args == ["--help"] else ("panicreset 0.2.0" in output)


def test_verify_success_message_does_not_disclose_credential_role(monkeypatch, tmp_path, capsys):
    credentials = _configure_paths(monkeypatch, tmp_path)
    from argon2 import PasswordHasher
    from argon2.low_level import Type

    auth = cli.Authentication(
        credentials,
        lock_path=tmp_path / "config" / ".credentials.lock",
        kdf_memory_cost=1024,
        kdf_time_cost=1,
    )
    auth.hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    monkeypatch.setattr(cli, "get_authentication", lambda: auth)

    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "normal passphrase 2026")
    assert cli.verify() == 0
    normal_output = capsys.readouterr().out

    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "duress passphrase 2026")
    assert cli.verify() == 0
    duress_output = capsys.readouterr().out
    assert normal_output == duress_output == "Authentication successful.\n"


def test_status_does_not_disclose_emergency_state(monkeypatch, tmp_path, capsys):
    credentials = _configure_paths(monkeypatch, tmp_path)
    from argon2 import PasswordHasher
    from argon2.low_level import Type

    auth = cli.Authentication(
        credentials,
        lock_path=tmp_path / "config" / ".credentials.lock",
        kdf_memory_cost=1024,
        kdf_time_cost=1,
    )
    auth.hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    monkeypatch.setattr(cli, "get_authentication", lambda: auth)
    assert cli.status() == 0
    ready_output = capsys.readouterr().out
    auth.authenticate("duress passphrase 2026")
    assert cli.status() == 0
    emergency_output = capsys.readouterr().out
    assert ready_output == emergency_output == "PanicReset: Configured\n"



def test_encrypt_decrypt_cli_round_trip(monkeypatch, tmp_path):
    from argon2 import PasswordHasher
    from argon2.low_level import Type

    credentials = _configure_paths(monkeypatch, tmp_path)
    auth = cli.Authentication(
        credentials,
        lock_path=tmp_path / "config" / ".credentials.lock",
        kdf_memory_cost=1024,
        kdf_time_cost=1,
    )
    auth.hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    monkeypatch.setattr(cli, "get_authentication", lambda: auth)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "normal passphrase 2026")

    source = tmp_path / "source.txt"
    source.write_bytes(b"private test payload")
    source.chmod(0o600)
    encrypted = tmp_path / "source.prv"
    decrypted = tmp_path / "restored.txt"

    assert cli.main(["encrypt", str(source), str(encrypted)]) == 0
    assert encrypted.read_bytes() != source.read_bytes()
    assert cli.main(["decrypt", str(encrypted), str(decrypted)]) == 0
    assert decrypted.read_bytes() == source.read_bytes()


def test_encrypt_cli_refuses_to_overwrite_destination(monkeypatch, tmp_path, capsys):
    from argon2 import PasswordHasher
    from argon2.low_level import Type

    credentials = _configure_paths(monkeypatch, tmp_path)
    auth = cli.Authentication(
        credentials,
        lock_path=tmp_path / "config" / ".credentials.lock",
        kdf_memory_cost=1024,
        kdf_time_cost=1,
    )
    auth.hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    monkeypatch.setattr(cli, "get_authentication", lambda: auth)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "normal passphrase 2026")

    source = tmp_path / "source.txt"
    source.write_bytes(b"payload")
    source.chmod(0o600)
    destination = tmp_path / "existing.prv"
    destination.write_bytes(b"keep me")

    assert cli.main(["encrypt", str(source), str(destination)]) == 1
    assert destination.read_bytes() == b"keep me"
    assert "refusing to overwrite" in capsys.readouterr().err



def test_decrypt_cli_fails_closed_after_duress_transition(monkeypatch, tmp_path, capsys):
    from argon2 import PasswordHasher
    from argon2.low_level import Type

    credentials = _configure_paths(monkeypatch, tmp_path)
    auth = cli.Authentication(
        credentials,
        lock_path=tmp_path / "config" / ".credentials.lock",
        kdf_memory_cost=1024,
        kdf_time_cost=1,
    )
    auth.hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    monkeypatch.setattr(cli, "get_authentication", lambda: auth)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "normal passphrase 2026")

    source = tmp_path / "source.txt"
    source.write_bytes(b"private test payload")
    source.chmod(0o600)
    encrypted = tmp_path / "source.prv"
    assert cli.main(["encrypt", str(source), str(encrypted)]) == 0

    auth.authenticate("duress passphrase 2026")
    restored = tmp_path / "restored.txt"
    assert cli.main(["decrypt", str(encrypted), str(restored)]) == 1
    assert not restored.exists()
    assert "File operation failed" in capsys.readouterr().err

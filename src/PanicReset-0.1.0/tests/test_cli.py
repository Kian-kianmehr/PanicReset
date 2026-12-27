from pathlib import Path

from panicreset import main as cli


def test_status_not_configured(monkeypatch, tmp_path, capsys):
    password_file = tmp_path / "password.hash"
    monkeypatch.setattr(cli, "PASSWORD_FILE", password_file)

    result = cli.status()

    output = capsys.readouterr().out

    assert result == 0
    assert "Not configured" in output


def test_status_configured(monkeypatch, tmp_path, capsys):
    password_file = tmp_path / "password.hash"
    password_file.write_text("test-hash")

    monkeypatch.setattr(cli, "PASSWORD_FILE", password_file)

    result = cli.status()

    output = capsys.readouterr().out

    assert result == 0
    assert "Configured" in output


def test_setup_password(monkeypatch, tmp_path, capsys):
    password_file = tmp_path / "password.hash"
    monkeypatch.setattr(cli, "PASSWORD_FILE", password_file)

    passwords = iter(["TestPassword123", "TestPassword123"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: next(passwords))

    result = cli.setup()

    assert result == 0
    assert password_file.exists()
    assert "configured successfully" in capsys.readouterr().out
"""XDG-compliant paths used by PanicReset."""

import os
from pathlib import Path

APP_NAME = "panicreset"


def _xdg_path(variable: str, fallback: Path) -> Path:
    raw = os.environ.get(variable)
    path = Path(raw).expanduser() if raw else fallback
    if not path.is_absolute():
        raise ValueError(f"{variable} must be an absolute path")
    return path


def get_config_dir() -> Path:
    return _xdg_path("XDG_CONFIG_HOME", Path.home() / ".config") / APP_NAME


def get_data_dir() -> Path:
    return _xdg_path("XDG_DATA_HOME", Path.home() / ".local" / "share") / APP_NAME


CONFIG_DIR = get_config_dir()
DATA_DIR = get_data_dir()
PASSWORD_FILE = CONFIG_DIR / "password.hash"

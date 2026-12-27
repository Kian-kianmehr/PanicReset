"""XDG paths used by PanicReset."""

from __future__ import annotations

import os
from dataclasses import dataclass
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


@dataclass(frozen=True, slots=True)
class Paths:
    config_dir: Path
    data_dir: Path

    @property
    def credentials_file(self) -> Path:
        return self.config_dir / "credentials.json"

    @property
    def lock_file(self) -> Path:
        return self.config_dir / ".credentials.lock"

    @property
    def log_file(self) -> Path:
        return self.data_dir / "audit.jsonl"


PATHS = Paths(get_config_dir(), get_data_dir())
CONFIG_DIR = PATHS.config_dir
DATA_DIR = PATHS.data_dir
CREDENTIALS_FILE = PATHS.credentials_file
LOCK_FILE = PATHS.lock_file
AUDIT_LOG = PATHS.log_file
# Kept as a deprecated alias so callers can discover the credential file path.
PASSWORD_FILE = CREDENTIALS_FILE

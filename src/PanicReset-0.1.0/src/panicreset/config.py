import os
from pathlib import Path


APP_NAME = "panicreset"


def get_config_dir() -> Path:
    base_dir = Path(
        os.environ.get(
            "XDG_CONFIG_HOME",
            Path.home() / ".config"
        )
    )
    return base_dir / APP_NAME


def get_data_dir() -> Path:
    base_dir = Path(
        os.environ.get(
            "XDG_DATA_HOME",
            Path.home() / ".local" / "share"
        )
    )
    return base_dir / APP_NAME


CONFIG_DIR = get_config_dir()
DATA_DIR = get_data_dir()
PASSWORD_FILE = CONFIG_DIR / "password.hash"
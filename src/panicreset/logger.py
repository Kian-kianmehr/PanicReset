"""Minimal file logging; secrets must never be passed to this logger."""

import logging

from panicreset.config import DATA_DIR


def get_logger() -> logging.Logger:
    DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        DATA_DIR.chmod(0o700)
    except OSError:
        pass
    logger = logging.getLogger("panicreset")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler(DATA_DIR / "panicreset.log", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    return logger

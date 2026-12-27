import logging

from panicreset.config import DATA_DIR


def get_logger() -> logging.Logger:
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("panicreset")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        handler = logging.FileHandler(
            DATA_DIR / "panicreset.log",
            encoding="utf-8"
        )

        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s"
            )
        )

        logger.addHandler(handler)

    return logger
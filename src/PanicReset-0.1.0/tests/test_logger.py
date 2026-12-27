import logging

from panicreset.logger import get_logger


def test_logger_creates_log_file(tmp_path, monkeypatch):
    logger = logging.getLogger("panicreset")
    old_handlers = logger.handlers[:]

    for handler in old_handlers:
        logger.removeHandler(handler)

    monkeypatch.setattr(
        "panicreset.logger.DATA_DIR",
        tmp_path
    )

    try:
        logger = get_logger()
        logger.info("Test event")

        log_file = tmp_path / "panicreset.log"

        assert log_file.exists()
        assert "Test event" in log_file.read_text()

    finally:
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()

        for handler in old_handlers:
            logger.addHandler(handler)
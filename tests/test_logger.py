import json
import logging

import panicreset.logger as audit


def test_logger_writes_structured_private_event(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(audit, "AUDIT_LOG", tmp_path / "data" / "audit.jsonl")
    logger = logging.getLogger("panicreset")
    old_handlers = logger.handlers[:]
    for handler in old_handlers:
        logger.removeHandler(handler)
    try:
        test_logger = audit.get_logger()
        test_logger.info("authentication.attempted")
        record = json.loads((tmp_path / "data" / "audit.jsonl").read_text())
        assert record["event"] == "authentication.attempted"
        assert record["level"] == "info"
        assert (tmp_path / "data" / "audit.jsonl").stat().st_mode & 0o777 == 0o600
    finally:
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()
        for handler in old_handlers:
            logger.addHandler(handler)


def test_unknown_log_message_is_sanitized(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(audit, "AUDIT_LOG", tmp_path / "data" / "audit.jsonl")
    logger = logging.getLogger("panicreset")
    old_handlers = logger.handlers[:]
    for handler in old_handlers:
        logger.removeHandler(handler)
    try:
        audit.get_logger().info("password=very-secret")
        content = (tmp_path / "data" / "audit.jsonl").read_text()
        assert "very-secret" not in content
        assert "application.event" in content
    finally:
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()
        for handler in old_handlers:
            logger.addHandler(handler)

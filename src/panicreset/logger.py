"""Structured audit logging that deliberately excludes credential outcomes."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from panicreset.config import AUDIT_LOG, DATA_DIR
from panicreset.secureio import ensure_private_directory, secure_append


class _JsonAuditHandler(logging.Handler):
    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path

    def emit(self, record: logging.LogRecord) -> None:
        try:
            # Only fixed event identifiers are recorded; no message arguments or secrets.
            event = record.getMessage()
            if event not in {
                "authentication.attempted",
                "credentials.enrollment_attempted",
                "credentials.change_attempted",
            }:
                event = "application.event"
            payload = {
                "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
                "event": event,
                "level": record.levelname.lower(),
            }
            secure_append(self.path, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
        except Exception:
            self.handleError(record)


def get_logger() -> logging.Logger:
    logger = logging.getLogger("panicreset")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not any(isinstance(handler, (_JsonAuditHandler, logging.NullHandler)) for handler in logger.handlers):
        try:
            ensure_private_directory(DATA_DIR)
            logger.addHandler(_JsonAuditHandler(AUDIT_LOG))
        except OSError:
            # Logging must not be an authentication dependency or lock users out.
            logger.addHandler(logging.NullHandler())
    return logger

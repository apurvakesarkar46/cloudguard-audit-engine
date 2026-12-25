"""Structured logging configuration that avoids leaking secrets."""

from __future__ import annotations

import logging
import sys

REDACTED_KEYS = ("password", "secret", "token", "authorization", "api_key", "credential")


class SecretRedactingFilter(logging.Filter):
    """Best-effort filter masking accidental secret key/value substrings."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        lower = msg.lower()
        for key in REDACTED_KEYS:
            if f"{key}=" in lower or f'"{key}":' in lower:
                record.msg = f"[redacted sensitive log message containing '{key}']"
                record.args = ()
                break
        return True


def configure_logging(level: str = "INFO") -> None:
    """Configure clean stdout structured-style logging."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
    )
    handler.addFilter(SecretRedactingFilter())

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(numeric_level)
    root.addHandler(handler)
    # Reduce noisy third-party loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

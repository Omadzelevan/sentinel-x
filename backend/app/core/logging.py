"""Logging configuration with secret redaction.

Log records are scrubbed for anything that looks like a bearer token, API key
or query-string credential before they reach a handler.
"""

from __future__ import annotations

import logging
import re
import sys

_TOKEN_PATTERNS = [
    re.compile(r"(sxk_[0-9a-f]{12}_)[A-Za-z0-9_\-]+"),
    re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\.]+", re.IGNORECASE),
    re.compile(r"((?:token|key|password|ticket|secret)=)[^&\s\"']+", re.IGNORECASE),
]


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            return True
        redacted = message
        for pattern in _TOKEN_PATTERNS:
            redacted = pattern.sub(r"\1[REDACTED]", redacted)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper())
    # uvicorn's access logger logs the full path including query strings; the
    # redaction filter above covers it, and WS auth uses headers/tickets anyway.
    for name in ("uvicorn.access", "uvicorn.error", "sentinel"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True

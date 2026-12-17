"""Logging setup with secret redaction.

Device keys look like ``sxk_<12hex>_<token>``. Tested explicitly because logs
are the most common accidental credential leak.
"""

from __future__ import annotations

import logging
import re
import sys

_KEY_RE = re.compile(r"sxk_[0-9a-fA-F]{6,}_[A-Za-z0-9_\-]+")
_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;]+")
_PASSWORD_RE = re.compile(r"(?i)(password\s*[:=]\s*)[^\s,;]+")


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact(record.msg)
        if record.args:
            record.args = tuple(
                redact(arg) if isinstance(arg, str) else arg for arg in record.args
            )
        return True


def redact(value: str) -> str:
    value = _KEY_RE.sub("sxk_<redacted>", value)
    value = _BEARER_RE.sub(r"\1<redacted>", value)
    value = _PASSWORD_RE.sub(r"\1<redacted>", value)
    return value


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(RedactionFilter())
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")
    )
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    logging.getLogger("websockets").setLevel(logging.WARNING)

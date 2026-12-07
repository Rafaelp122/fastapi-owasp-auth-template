from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping, Sequence
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from typing import TextIO, cast

_request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

_REDACTED = "[REDACTED]"
_SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "password",
    "token",
    "secret",
    "cookie",
    "authorization",
    "csrf",
    "session_id",
)

_STANDARD_RECORD_ATTRS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


def get_request_id() -> str | None:
    """Return the active request correlation ID from contextvars."""
    return _request_id_var.get()


def set_request_id(request_id: str | None) -> Token[str | None]:
    """Bind the active request correlation ID to contextvars."""
    return _request_id_var.set(request_id)


def reset_request_id(token: Token[str | None]) -> None:
    """Restore the previous request correlation ID in contextvars."""
    _request_id_var.reset(token)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS)


def _sanitize_value(value: object) -> object:
    if isinstance(value, Mapping):
        sanitized: dict[str, object] = {}
        for raw_key, raw_val in cast(Mapping[object, object], value).items():
            key = str(raw_key)
            sanitized[key] = _REDACTED if _is_sensitive_key(key) else _sanitize_value(raw_val)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in cast(Sequence[object], value)]
    return value


class _RequestIdFilter(logging.Filter):
    """Ensure LogRecords carry request_id for both JSON and test capture handlers."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "request_id"):
            record.request_id = get_request_id()
        return True


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON with request correlation and redaction."""

    def format(self, record: logging.LogRecord) -> str:
        record_dict = cast(dict[str, object], record.__dict__)
        req_id = record_dict.get("request_id") or get_request_id()
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": req_id,
        }
        for key, value in record_dict.items():
            if key in _STANDARD_RECORD_ATTRS or key == "request_id" or key.startswith("_"):
                continue
            payload[key] = _REDACTED if _is_sensitive_key(key) else _sanitize_value(value)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            payload["stack_info"] = self.formatStack(record.stack_info)

        return json.dumps(payload, default=str, ensure_ascii=False)


class _JsonStreamHandler(logging.StreamHandler[TextIO]):
    """Marker StreamHandler subclass for idempotent JSON logging configuration."""


def configure_logging(level: str = "INFO") -> None:
    """Configure stdlib JSON logging without breaking pytest caplog propagation."""
    numeric_level = logging.getLevelNamesMapping().get(level.upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(numeric_level)

    app_handler = next(
        (h for h in root.handlers if isinstance(h, _JsonStreamHandler)),
        None,
    )
    if app_handler is None:
        handler = _JsonStreamHandler(sys.stdout)
        handler.setLevel(numeric_level)
        handler.setFormatter(JsonFormatter())
        handler.addFilter(_RequestIdFilter())
        root.addHandler(handler)
    else:
        app_handler.setLevel(numeric_level)

    app_logger = logging.getLogger("app")
    app_logger.propagate = True
    if not any(isinstance(f, _RequestIdFilter) for f in app_logger.filters):
        app_logger.addFilter(_RequestIdFilter())

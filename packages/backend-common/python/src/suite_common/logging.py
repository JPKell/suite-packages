"""LOG-001..003: JSON lines on stdout with the suite fields and redaction."""

from __future__ import annotations

import json
import logging
import sys
import traceback
from datetime import UTC, datetime
from typing import Any

from . import context
from .redact import redact, redact_text

_STD = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime", "taskName"}
_prompts_until: datetime | None = None


def prompts_enabled() -> bool:
    return _prompts_until is not None and datetime.now(UTC) < _prompts_until


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str, version: str, env: str) -> None:
        super().__init__()
        self.static = {"service": service, "version": version, "env": env}

    def format(self, record: logging.LogRecord) -> str:
        extra = {k: v for k, v in record.__dict__.items() if k not in _STD}
        allow = prompts_enabled()
        out: dict[str, Any] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname.lower(),
            **self.static,
            "msg": redact_text(record.getMessage()),
            "event": extra.pop("event", None) or f"log.{record.name}",
            "request_id": extra.pop("request_id", None) or context.request_id.get(),
            "trace_id": extra.pop("trace_id", None) or context.trace_id.get(),
            "user_sub": extra.pop("user_sub", None) or context.user_sub.get(),
            "route": extra.pop("route", None) or context.route.get(),
            "method": extra.pop("method", None),
            "status": extra.pop("status", None),
            "duration_ms": extra.pop("duration_ms", None),
        }
        data = extra.pop("data", None) or {}
        data.update(extra)
        if data:
            out["data"] = redact(data, allow_text=allow)
        if record.exc_info and record.exc_info[1] is not None:
            exc = record.exc_info[1]
            out["error"] = {"type": type(exc).__name__, "message": redact_text(str(exc))}
            if record.levelno >= logging.ERROR:
                out["error"]["stack"] = redact_text("".join(traceback.format_exception(exc)))
        return json.dumps(out, default=str, ensure_ascii=False)


def configure(service: str, version: str, env: str, level: str = "info", log_prompts_until: str | None = None) -> None:
    """Route the root, uvicorn and httpx loggers to JSON on stdout. Uvicorn's own access log is off;
    the RequestContext middleware writes one http.request line per request instead."""
    global _prompts_until
    _prompts_until = datetime.fromisoformat(log_prompts_until) if log_prompts_until else None
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service, version, env))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for name in ("uvicorn", "uvicorn.error"):
        lg = logging.getLogger(name)
        lg.handlers[:] = []
        lg.propagate = True
    logging.getLogger("uvicorn.access").disabled = True
    logging.getLogger("httpx").setLevel("WARNING")


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)

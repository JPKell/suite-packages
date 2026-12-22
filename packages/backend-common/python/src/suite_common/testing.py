"""Test helpers apps import (TEST-005)."""

from __future__ import annotations

import io
import logging

from .logging import JsonFormatter

KNOWN_SECRETS = {
    "bearer": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1XzEifQ.c2lnbmF0dXJlLXZhbHVl",
    "suite_key": "owgr_ABCDEFGHIJKLMNOP1234",  # gitleaks:allow (a made-up key the redaction test logs)
    "loadcoach_key": "lc_abcdefghijklmnop",
    "age_key": "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
    "db_url": "postgresql+asyncpg://jot:hunter2-db-password@postgres.suite.internal/jot",
    "email": "someone.private@example.org",
    "password_field": "correct horse battery staple",
}
KEY_ONLY = {"password_field"}


def assert_no_secrets_logged(emit=None) -> None:
    """Logs each known secret in several ways through the suite formatter and fails if any leaks.
    Pass `emit(logger)` to also exercise the app's own logging calls."""
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonFormatter("test", "0", "test"))
    logger = logging.getLogger("suite.secret-test")
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    try:
        for name, value in KNOWN_SECRETS.items():
            logger.info("under a key", extra={"data": {"password": value, "client_secret": value}})
            if name in KEY_ONLY:
                continue  # free text with no recognisable shape can only be caught by its key
            logger.info("value %s", value)
            logger.info("in data", extra={"data": {"password": KNOWN_SECRETS["password_field"], "note": value}})
            logger.info("header", extra={"data": {"headers": {"authorization": value, "cookie": f"__Host-session={value}"}}})
            try:
                raise RuntimeError(f"failed with {value}")
            except RuntimeError:
                logger.exception("error %s", name)
        if emit:
            emit(logger)
    finally:
        logger.removeHandler(handler)
    out = buf.getvalue()
    leaked = [n for n, v in KNOWN_SECRETS.items() if v in out]
    for marker in ("hunter2-db-password", "someone.private", "c2lnbmF0dXJlLXZhbHVl"):
        if marker in out:
            leaked.append(marker)
    assert not leaked, f"secrets reached the log: {leaked}"

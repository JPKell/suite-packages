"""LOG-003 redaction: key names and value patterns that must never reach a log."""

from __future__ import annotations

import re
from typing import Any

SECRET_KEYS = re.compile(
    r"(pass(word)?|secret|token|api[_-]?key|authorization|cookie|set-cookie|session|code_verifier|"
    r"^code$|^state$|^nonce$|totp|otp|private[_-]?key|credential|prompt|response_text|completion|body|content)",
    re.IGNORECASE,
)
VALUE_PATTERNS = [
    (re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE), "Bearer [redacted]"),
    (re.compile(r"\b(lc|owgr|owg|sk|pk|ghp|gho|github_pat|xox[bap])_[A-Za-z0-9_-]{8,}"), "[redacted-token]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[redacted-jwt]"),
    (re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]+"), "[redacted-age-key]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[redacted-key]"),
    (re.compile(r"(postgres(?:ql)?(?:\+\w+)?://[^:/\s]+:)[^@\s]+@"), r"\1[redacted]@"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"), r"***@\1"),
]
REDACTED = "[redacted]"


def redact_text(text: str) -> str:
    for pattern, repl in VALUE_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def redact(value: Any, key: str | None = None, *, allow_text: bool = False) -> Any:
    """Recursively redact. `allow_text` keeps prompt/response fields (only while LOG_PROMPTS is on)."""
    keep_text = allow_text and key is not None and re.search(r"prompt|response_text|completion", key, re.IGNORECASE)
    if key is not None and SECRET_KEYS.search(key) and not keep_text:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact(v, str(k), allow_text=allow_text) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, allow_text=allow_text) for v in value]
    return value

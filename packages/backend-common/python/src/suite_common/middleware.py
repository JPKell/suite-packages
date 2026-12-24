"""Pure ASGI middleware: request context + access log, security headers, body size limit."""

from __future__ import annotations

import logging
import re
import secrets
import time
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import context
from .errors import _accepts_html, _is_api_path, error_body
from .ids import uuid7

log = logging.getLogger("suite.http")
_ID = re.compile(r"^[0-9A-Za-z-]{16,40}$")
_TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$")
QUIET_PATHS = ("/health", "/health/ready")


def _header(scope: Scope, name: bytes) -> str | None:
    for k, v in scope.get("headers", []):
        if k == name:
            return v.decode("latin-1")
    return None


class RequestContextMiddleware:
    """X-Request-ID in and out, traceparent, one `http.request` log line per request (LOG-002)."""

    def __init__(self, app: ASGIApp, *, app_name: str | None = None) -> None:
        self.app = app
        self.app_name = app_name

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        incoming = _header(scope, b"x-request-id")
        rid = incoming if incoming and _ID.match(incoming) else str(uuid7())
        tp = _header(scope, b"traceparent")
        m = _TRACEPARENT.match(tp or "")
        path = scope.get("path", "")
        html_ok = not _is_api_path(path) and _accepts_html(_header(scope, b"accept"))
        tokens = [
            context.request_id.set(rid),
            context.traceparent.set(tp if m else None),
            context.trace_id.set(m.group(1) if m else None),
            context.user_sub.set(None),
            context.route.set(None),
            context.wants_html.set(html_ok),
            context.app_name.set(self.app_name),
        ]
        status = 500
        start = time.perf_counter()

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message.setdefault("headers", []).append((b"x-request-id", rid.encode()))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            route = scope.get("route")
            log.log(
                logging.DEBUG if path in QUIET_PATHS else logging.INFO,
                "%s %s %s",
                scope.get("method"),
                getattr(route, "path", path),
                status,
                extra={
                    "event": "http.request",
                    "method": scope.get("method"),
                    "status": status,
                    "route": getattr(route, "path", None) or "unmatched",
                    "duration_ms": round((time.perf_counter() - start) * 1000, 1),
                },
            )
            for var, tok in zip(
                (
                    context.request_id,
                    context.traceparent,
                    context.trace_id,
                    context.user_sub,
                    context.route,
                    context.wants_html,
                    context.app_name,
                ),
                tokens,
                strict=True,
            ):
                var.reset(tok)


DEFAULT_CSP = (
    "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; "
    "style-src 'self'; script-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'self'; object-src 'none'"
)


def build_csp(extra: dict[str, str] | None = None) -> str:
    """The suite policy with an app's exceptions (SECURITY-006). `extra` adds a directive or
    replaces one, e.g. {"style-src-attr": "'unsafe-inline'"}; each exception needs a decision."""
    rules = dict(part.strip().split(" ", 1) for part in DEFAULT_CSP.split(";"))
    for name, value in (extra or {}).items():
        if not name.replace("-", "").isalpha() or any(c in value for c in ";,\r\n"):
            raise ValueError(f"bad CSP directive {name!r}")
        rules[name] = value
    return "; ".join(f"{k} {v}" for k, v in rules.items())


NONCE_PLACEHOLDER = "__CSP_NONCE__"


class SecurityHeadersMiddleware:
    """SECURITY-006. Pass `permissions` such as {"microphone": "(self)"} for features the app uses.

    `style_nonce=True` makes a fresh nonce for every request, allows `<style>` elements that carry
    it (`style-src-elem 'self' 'nonce-…'`), and puts it in `scope["state"]["csp_nonce"]` for
    `mount_spa` to write into index.html. For editors (CodeMirror, Tiptap) that add their own
    style sheets; injected `<style>` elements without the nonce stay blocked."""

    def __init__(
        self,
        app: ASGIApp,
        csp: str = DEFAULT_CSP,
        permissions: dict[str, str] | None = None,
        hsts: bool = True,
        style_nonce: bool = False,
    ) -> None:
        self.app = app
        self.csp = csp
        self.style_nonce = style_nonce
        features = {"camera": "()", "microphone": "()", "geolocation": "()", "payment": "()", "usb": "()", **(permissions or {})}
        self.headers = [
            (b"content-security-policy", csp.encode()),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"permissions-policy", ", ".join(f"{k}={v}" for k, v in features.items()).encode()),
            (b"cross-origin-opener-policy", b"same-origin"),
            (b"cross-origin-resource-policy", b"same-origin"),
        ]
        if hsts:
            self.headers.append((b"strict-transport-security", b"max-age=63072000; includeSubDomains"))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = self.headers
        if self.style_nonce:
            nonce = secrets.token_urlsafe(18)
            scope.setdefault("state", {})["csp_nonce"] = nonce
            rules = [r for r in self.csp.split("; ") if not r.startswith("style-src-elem ")]
            csp = "; ".join([*rules, f"style-src-elem 'self' 'nonce-{nonce}'"])
            headers = [(b"content-security-policy", csp.encode()), *self.headers[1:]]

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = {k for k, _ in message.get("headers", [])}
                message.setdefault("headers", []).extend(h for h in headers if h[0] not in existing)
            await send(message)

        await self.app(scope, receive, send_wrapper)


class BodyLimitMiddleware:
    """SECURITY-005: reject bodies over `max_bytes` with payload_too_large."""

    def __init__(self, app: ASGIApp, max_bytes: int = 1_048_576) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        length = _header(scope, b"content-length")
        if length and length.isdigit() and int(length) > self.max_bytes:
            return await _too_large(send)
        seen = 0

        async def limited() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    raise _TooLarge
            return message

        try:
            await self.app(scope, limited, send)
        except _TooLarge:
            await _too_large(send)


class _TooLarge(Exception):
    pass


async def _too_large(send: Send) -> None:
    import json

    body: dict[str, Any] = error_body("payload_too_large", "That is too large. Try a smaller file.")
    raw = json.dumps(body).encode()
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": raw})

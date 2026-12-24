"""API-003 & UI-007: one error shape for API responses, one formatted error page for browser navigations."""

from __future__ import annotations

import base64
import hashlib
import html
import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import context

log = logging.getLogger("suite.errors")

STATUS_CODES = {
    400: "bad_request", 401: "unauthenticated", 403: "forbidden", 404: "not_found", 405: "bad_request",
    409: "conflict", 410: "gone", 413: "payload_too_large", 422: "validation_failed", 429: "rate_limited",
    500: "internal", 502: "dependency_unavailable", 503: "dependency_unavailable", 504: "dependency_unavailable",
}
MESSAGES = {
    "bad_request": "The request could not be understood. Check it and try again.",
    "unauthenticated": "You are not signed in. Sign in and try again.",
    "forbidden": "You do not have access to this. Ask an admin if you need it.",
    "scope_missing": "This sign-in does not allow that action. Sign in again to grant it.",
    "not_found": "That does not exist or you cannot see it.",
    "conflict": "That changed since you loaded it. Reload and try again.",
    "gone": "That has been removed.",
    "payload_too_large": "That is too large. Try a smaller file.",
    "validation_failed": "Some fields need fixing. Check the highlighted fields and try again.",
    "rate_limited": "Too many requests. Wait a moment and try again.",
    "internal": "Something went wrong on our side. Try again; if it keeps happening, tell an admin.",
    "dependency_unavailable": "A service this needs is not available right now. Try again shortly.",
}

_API_PREFIXES = ("/api/", "/health/", "/v1/", "/owg/")
_API_EXACT = {"/api", "/health", "/mcp", "/metrics", "/openapi.json"}

_HEADINGS = {
    400: "That request could not be completed",
    401: "Sign in to continue",
    403: "You do not have access to this page",
    404: "This page does not exist",
    405: "That request could not be completed",
    409: "Something changed",
    410: "This page has been removed",
    413: "That upload is too large",
    422: "Some fields need fixing",
    429: "Too many requests",
    500: "Something went wrong on our side",
    502: "Temporarily unavailable",
    503: "Temporarily unavailable",
    504: "Temporarily unavailable",
}

# Inline SVG icons in the @jpkell/icons style (24px viewBox, 1.75 stroke, round caps/joins).
_ICONS = {
    "lock": (
        '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" '
        'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>'
    ),
    "search": (
        '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" '
        'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>'
    ),
    "clock": (
        '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" '
        'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>'
    ),
    "error": (
        '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" '
        'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="12" cy="12" r="9"/><path d="M12 8v5"/><path d="M12 16.5h.01"/></svg>'
    ),
}

# Self-contained Hearth token palette (light + dark via prefers-color-scheme) so the page
# renders cleanly even during maintenance or outages with zero external requests.
_ERROR_CSS = """
:root {
  --font-sans: "Figtree Variable", "Figtree", ui-sans-serif, system-ui, -apple-system, sans-serif;
  --font-mono: "Fira Code Variable", "Fira Code", ui-monospace, SFMono-Regular, monospace;
  --bg: oklch(97.5% 0.018 75);
  --surface: oklch(99% 0.008 75);
  --border: oklch(90.5% 0.018 75);
  --text: oklch(24% 0.018 75);
  --text-muted: oklch(53.5% 0.018 75);
  --text-faint: oklch(63.5% 0.018 75);
  --highlight: oklch(53% 0.119 65);
  --highlight-fg: oklch(99% 0.004 65);
  --highlight-soft: oklch(94% 0.0406 65);
  --highlight-hover: oklch(48% 0.1078 65);
  --warning: oklch(52.5% 0.1109 75);
  --warning-soft: oklch(94% 0.0489 75);
  --danger: oklch(54.5% 0.18 25);
  --danger-soft: oklch(94% 0.0301 25);
  --shadow-md: 0 4px 12px oklch(0% 0 0 / 0.08), 0 2px 4px oklch(0% 0 0 / 0.05);
  color-scheme: light;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: oklch(19% 0.0162 75);
    --surface: oklch(21.5% 0.0162 75);
    --border: oklch(30% 0.0162 75);
    --text: oklch(94% 0.0162 75);
    --text-muted: oklch(62.5% 0.0162 75);
    --text-faint: oklch(52.5% 0.0162 75);
    --highlight: oklch(66.5% 0.1493 65);
    --highlight-fg: oklch(16% 0.03 65);
    --highlight-soft: oklch(29% 0.06 65);
    --highlight-hover: oklch(71.5% 0.1493 65);
    --warning: oklch(66.5% 0.1404 75);
    --warning-soft: oklch(29% 0.06 75);
    --danger: oklch(67.5% 0.18 25);
    --danger-soft: oklch(29% 0.06 25);
    --shadow-md: 0 4px 12px oklch(0% 0 0 / 0.45);
    color-scheme: dark;
  }
}
* { box-sizing: border-box; }
html, body { height: 100%; margin: 0; }
body {
  font-family: var(--font-sans);
  font-size: 15px;
  line-height: 1.6;
  background: var(--bg);
  color: var(--text);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  -webkit-font-smoothing: antialiased;
}
main {
  width: 100%;
  max-width: 480px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  box-shadow: var(--shadow-md);
  padding: 36px 32px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}
.app-name {
  margin: 0 0 4px;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--text-faint);
}
.badge {
  width: 48px;
  height: 48px;
  border-radius: 9999px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--highlight-soft);
  color: var(--highlight);
}
.badge-warning { background: var(--warning-soft); color: var(--warning); }
.badge-danger { background: var(--danger-soft); color: var(--danger); }
.status {
  margin: 4px 0 0;
  font-size: 13px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  color: var(--text-muted);
}
h1 {
  margin: 0;
  font-size: 22px;
  line-height: 1.35;
  font-weight: 600;
  color: var(--text);
}
.message {
  margin: 0;
  max-width: 38ch;
  color: var(--text-muted);
}
.actions {
  margin-top: 12px;
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  justify-content: center;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 38px;
  padding: 0 16px;
  border-radius: 8px;
  font-size: 14px;
  font-weight: 600;
  text-decoration: none;
  border: 1px solid transparent;
  transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), border-color 120ms cubic-bezier(0.2, 0, 0, 1);
}
.btn:focus-visible { outline: 2px solid var(--highlight); outline-offset: 2px; }
.btn-primary { background: var(--highlight); color: var(--highlight-fg); }
.btn-primary:hover { background: var(--highlight-hover); }
.btn-secondary { background: transparent; color: var(--text); border-color: var(--border); }
.btn-secondary:hover { background: var(--bg); }
.meta {
  margin: 12px 0 0;
  font-size: 12px;
  color: var(--text-faint);
}
.meta code { font-family: var(--font-mono); }
@media (prefers-reduced-motion: reduce) {
  .btn { transition: none; }
}
""".strip()

_ERROR_STYLE_HASH = base64.b64encode(hashlib.sha256(_ERROR_CSS.encode("utf-8")).digest()).decode("ascii")
_ERROR_CSP = (
    f"default-src 'none'; style-src 'sha256-{_ERROR_STYLE_HASH}'; "
    "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def _is_api_path(path: str) -> bool:
    return path in _API_EXACT or path.startswith(_API_PREFIXES)


def _accepts_html(accept: str | None) -> bool:
    """True when Accept explicitly prefers HTML over JSON (`*/*` alone stays JSON)."""
    if not accept:
        return False
    html_q: float | None = None
    json_q: float | None = None
    for part in accept.split(","):
        pieces = [p.strip() for p in part.split(";") if p.strip()]
        if not pieces:
            continue
        media = pieces[0].lower()
        q = 1.0
        for param in pieces[1:]:
            if param.lower().startswith("q="):
                try:
                    q = float(param[2:])
                except ValueError:
                    q = 0.0
        if media in ("text/html", "application/xhtml+xml"):
            html_q = max(html_q or 0.0, q)
        elif media in ("application/json", "application/problem+json"):
            json_q = max(json_q or 0.0, q)
    if not html_q or html_q <= 0:
        return False
    return not (json_q is not None and json_q > html_q)


def wants_html(request: Request) -> bool:
    """True when a browser navigation to a non-API page should receive the standard HTML error page."""
    return not _is_api_path(request.url.path) and _accepts_html(request.headers.get("accept"))


def _format_app_name(name: str | None) -> str | None:
    if not name:
        return None
    if "-" in name or "_" in name:
        return " ".join(part.capitalize() for part in name.replace("_", "-").split("-") if part)
    return name


def render_error_page(
    status: int,
    code: str,
    message: str,
    *,
    request_id: str | None = None,
    app_name: str | None = None,
) -> str:
    """Render the standard suite error page (UI-007) as self-contained HTML."""
    heading = _HEADINGS.get(status, "Something went wrong on our side" if status >= 500 else "That request could not be completed")
    if status in (401, 403):
        icon_key, tone = "lock", ""
    elif status in (404, 410):
        icon_key, tone = "search", ""
    elif status in (429, 502, 503, 504) or code == "dependency_unavailable":
        icon_key, tone = "clock", " badge-warning"
    elif status >= 500:
        icon_key, tone = "error", " badge-danger"
    else:
        icon_key, tone = "error", ""

    brand = _format_app_name(app_name)
    title_text = f"{status} · {heading}" if not brand else f"{status} · {heading} · {brand}"
    app_html = f'<p class="app-name">{html.escape(brand)}</p>' if brand else ""

    if status in (429, 500, 502, 503, 504) or code == "dependency_unavailable":
        actions_html = (
            '<a class="btn btn-primary" href="">Try again</a>'
            '<a class="btn btn-secondary" href="/">Go home</a>'
        )
    elif status == 401:
        actions_html = (
            '<a class="btn btn-primary" href="/auth/login">Sign in</a>'
            '<a class="btn btn-secondary" href="/">Go home</a>'
        )
    else:
        actions_html = '<a class="btn btn-primary" href="/">Go home</a>'

    rid_html = f'<p class="meta">Request ID <code>{html.escape(request_id)}</code></p>' if request_id else ""

    return (
        "<!doctype html>"
        '<html lang="en">'
        "<head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title_text)}</title>"
        f"<style>{_ERROR_CSS}</style>"
        "</head>"
        "<body>"
        "<main>"
        f"{app_html}"
        f'<span class="badge{tone}">{_ICONS[icon_key]}</span>'
        f'<p class="status">{status}</p>'
        f"<h1>{html.escape(heading)}</h1>"
        f'<p class="message">{html.escape(message)}</p>'
        f'<div class="actions">{actions_html}</div>'
        f"{rid_html}"
        "</main>"
        "</body>"
        "</html>"
    )


class SuiteError(Exception):
    """Raise this from any route. `code` must be a standard code or an app-specific snake_case code."""

    def __init__(self, code: str, message: str | None = None, *, status: int | None = None,
                 details: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> None:
        self.code = code
        self.status = status or next((s for s, c in STATUS_CODES.items() if c == code), 400 if code != "scope_missing" else 403)
        self.message = message or MESSAGES.get(code, MESSAGES["bad_request"])
        self.details = details or {}
        self.headers = headers
        super().__init__(f"{code}: {self.message}")


class NotFound(SuiteError):
    def __init__(self, message: str | None = None, **details: Any) -> None:
        super().__init__("not_found", message, details=details)


class Forbidden(SuiteError):
    def __init__(self, message: str | None = None) -> None:
        super().__init__("forbidden", message)


class DependencyUnavailable(SuiteError):
    def __init__(self, dependency: str, message: str | None = None, retry_after: int | None = None) -> None:
        super().__init__("dependency_unavailable", message, details={"dependency": dependency},
                         headers={"Retry-After": str(retry_after)} if retry_after else None)


def error_body(code: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "details": details or {}, "request_id": context.request_id.get()}}


def error_page_response(
    code: str,
    message: str,
    status: int,
    *,
    headers: dict[str, str] | None = None,
    app_name: str | None = None,
) -> HTMLResponse:
    """Return the standard formatted suite error page (UI-007)."""
    rid = context.request_id.get()
    resolved_app = app_name if app_name is not None else context.app_name.get()
    merged = {
        "content-security-policy": _ERROR_CSP,
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "cache-control": "no-store",
        "vary": "Accept",
        **(headers or {}),
    }
    page = render_error_page(status, code, message, request_id=rid, app_name=resolved_app)
    return HTMLResponse(page, status_code=status, headers=merged)


def error_response(
    code: str,
    message: str,
    status: int,
    details: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    *,
    request: Request | None = None,
    app_name: str | None = None,
) -> Response:
    """Return the standard HTML error page for browser navigations (UI-007) or API-003 JSON otherwise."""
    as_html = wants_html(request) if request is not None else context.wants_html.get()
    if as_html:
        return error_page_response(code, message, status, headers=headers, app_name=app_name)
    return JSONResponse(error_body(code, message, details), status_code=status, headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(SuiteError)
    async def _suite(request: Request, exc: SuiteError) -> Response:
        return error_response(exc.code, exc.message, exc.status, exc.details, exc.headers, request=request)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> Response:
        fields = [{"loc": [str(p) for p in e["loc"]], "message": e["msg"], "type": e["type"]} for e in exc.errors()]
        return error_response("validation_failed", MESSAGES["validation_failed"], 422, {"fields": fields}, request=request)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> Response:
        code = STATUS_CODES.get(exc.status_code, "internal" if exc.status_code >= 500 else "bad_request")
        message = exc.detail if isinstance(exc.detail, str) and exc.status_code < 500 and exc.detail not in ("Not Found", "Method Not Allowed") else MESSAGES[code]
        return error_response(code, message, exc.status_code, headers=getattr(exc, "headers", None), request=request)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> Response:
        log.error("unhandled error", exc_info=exc, extra={"event": "http.unhandled_error"})
        return error_response("internal", MESSAGES["internal"], 500, request=request)

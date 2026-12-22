"""API-003: one error shape for every non-2xx JSON response."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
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


def error_response(code: str, message: str, status: int, details: dict[str, Any] | None = None,
                   headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(error_body(code, message, details), status_code=status, headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(SuiteError)
    async def _suite(_: Request, exc: SuiteError) -> JSONResponse:
        return error_response(exc.code, exc.message, exc.status, exc.details, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        fields = [{"loc": [str(p) for p in e["loc"]], "message": e["msg"], "type": e["type"]} for e in exc.errors()]
        return error_response("validation_failed", MESSAGES["validation_failed"], 422, {"fields": fields})

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = STATUS_CODES.get(exc.status_code, "internal" if exc.status_code >= 500 else "bad_request")
        message = exc.detail if isinstance(exc.detail, str) and exc.status_code < 500 and exc.detail not in ("Not Found", "Method Not Allowed") else MESSAGES[code]
        return error_response(code, message, exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled error", exc_info=exc, extra={"event": "http.unhandled_error"})
        return error_response("internal", MESSAGES["internal"], 500)

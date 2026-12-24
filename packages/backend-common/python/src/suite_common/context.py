"""Per-request context shared by logging, errors and outbound calls."""

from contextvars import ContextVar

request_id: ContextVar[str | None] = ContextVar("request_id", default=None)
trace_id: ContextVar[str | None] = ContextVar("trace_id", default=None)
traceparent: ContextVar[str | None] = ContextVar("traceparent", default=None)
user_sub: ContextVar[str | None] = ContextVar("user_sub", default=None)
route: ContextVar[str | None] = ContextVar("route", default=None)
wants_html: ContextVar[bool] = ContextVar("wants_html", default=False)
app_name: ContextVar[str | None] = ContextVar("app_name", default=None)

"""Outbound HTTP for app → app and app → models calls: suite CA, client certificate (mTLS),
request id and traceparent forwarded, the person's token attached (AUTH-008)."""

from __future__ import annotations

import ssl
from pathlib import Path

import httpx

from . import context
from .settings import SuiteSettings

# The app's own suite certificate, mounted at /run/certs: cert.pem/key.pem as ops/step-ca/issue-cert.sh
# writes them, then tls.crt/tls.key, the names before 0.1.7 (kept until the next major release).
CLIENT_CERT_FILES = (("cert.pem", "key.pem"), ("tls.crt", "tls.key"))


def tls_context(settings: SuiteSettings, cert_dir: Path | None = None) -> ssl.SSLContext | bool:
    """Trust only the suite root and present the app's own certificate (mutual TLS), when it has one."""
    if settings.suite_ca_file is None:
        return True  # system trust (dev only; prod requires SUITE_CA_FILE)
    ctx = ssl.create_default_context(cafile=str(settings.suite_ca_file))
    cert_dir = cert_dir or Path("/run/certs")
    for cert, key in CLIENT_CERT_FILES:
        if (cert_dir / cert).exists() and (cert_dir / key).exists():
            ctx.load_cert_chain(cert_dir / cert, cert_dir / key)
            break
    return ctx


async def _forward_context(request: httpx.Request) -> None:
    if (rid := context.request_id.get()) and "x-request-id" not in request.headers:
        request.headers["x-request-id"] = rid
    if (tp := context.traceparent.get()) and "traceparent" not in request.headers:
        request.headers["traceparent"] = tp


def suite_client(settings: SuiteSettings, *, user_token: str | None = None, base_url: str = "",
                 timeout: float = 30.0, sensitivity: str | None = None) -> httpx.AsyncClient:
    """Use as `async with suite_client(settings, user_token=tok, base_url=str(settings.suite_api_url)) as c:`."""
    headers: dict[str, str] = {"user-agent": f"{settings.app_name}/{settings.app_version}"}
    if user_token:
        headers["authorization"] = f"Bearer {user_token}"
    if sensitivity:
        headers["x-suite-sensitivity"] = sensitivity
    return httpx.AsyncClient(base_url=base_url, headers=headers, timeout=timeout, verify=tls_context(settings),
                             event_hooks={"request": [_forward_context]}, follow_redirects=False)

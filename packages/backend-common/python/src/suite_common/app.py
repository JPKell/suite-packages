"""create_app(): a FastAPI app already wired to the suite standards."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from . import STANDARDS_VERSION
from .errors import NotFound, install_error_handlers
from .health import Check, health_router
from .logging import configure
from .middleware import (
    NONCE_PLACEHOLDER,
    BodyLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
    build_csp,
)
from .settings import SuiteSettings


def create_app(
    settings: SuiteSettings,
    *,
    checks: list[Check] | None = None,
    web_dir: Path | None = None,
    permissions: dict[str, str] | None = None,
    csp_extra: dict[str, str] | None = None,
    style_nonce: bool = False,
    max_body_bytes: int = 1_048_576,
    lifespan: Callable[[FastAPI], contextlib.AbstractAsyncContextManager[None]] | None = None,
    background: list[Callable[[], asyncio.Future | object]] | None = None,
) -> FastAPI:
    """Logging, error shape, request ids, security headers, body limit, health, OpenAPI at
    /api/v1/openapi.json and (if `web_dir` is given) the built React app with SPA fallback.

    `max_body_bytes` caps request bodies (1 MiB); raise it for uploads. `csp_extra` adds or
    replaces Content-Security-Policy directives (`build_csp`); each one needs a recorded decision.
    `style_nonce` allows `<style>` elements carrying a per-request nonce, which index.html gets
    in place of `__CSP_NONCE__` (see SecurityHeadersMiddleware)."""
    configure(settings.app_name, settings.app_version, settings.env, settings.log_level, settings.log_prompts_until)

    @contextlib.asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        tasks = [asyncio.create_task(fn()) for fn in (background or [])]  # type: ignore[arg-type]
        try:
            if lifespan:
                async with lifespan(app):
                    yield
            else:
                yield
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=_lifespan,
        openapi_url="/api/v1/openapi.json",
        docs_url=None if settings.is_prod else "/api/v1/docs",
        redoc_url=None,
    )
    install_error_handlers(app)
    app.include_router(health_router(settings.app_name, settings.app_version, STANDARDS_VERSION, checks))
    # Order: outermost first. Context must wrap everything so every line has a request id.
    app.add_middleware(BodyLimitMiddleware, max_bytes=max_body_bytes)
    app.add_middleware(
        SecurityHeadersMiddleware,
        csp=build_csp(csp_extra),
        permissions=permissions,
        hsts=settings.is_prod,
        style_nonce=style_nonce,
    )
    app.add_middleware(RequestContextMiddleware, app_name=settings.app_name)
    app.state.settings = settings

    if web_dir is not None:
        mount_spa(app, web_dir)
    return app


def mount_spa(app: FastAPI, web_dir: Path) -> None:
    """Serve Vite's build: hashed assets cached for a year, index.html never cached, SPA fallback.
    Call after adding API routes."""
    assets = web_dir / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")
    index = web_dir / "index.html"

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str, request: Request) -> Response:
        if path.startswith(("api/", "auth/", "health")):
            raise NotFound()
        candidate = (web_dir / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(web_dir.resolve()) and candidate != index.resolve():
            return FileResponse(candidate)
        # The per-request style nonce, if the app uses one (SecurityHeadersMiddleware style_nonce).
        nonce = getattr(request.state, "csp_nonce", "")
        html = index.read_text().replace(NONCE_PLACEHOLDER, nonce)
        return HTMLResponse(html, headers={"cache-control": "no-cache"})

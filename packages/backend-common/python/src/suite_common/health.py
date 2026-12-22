"""HEALTH-001..004: /health and /health/ready in the suite shape."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter
from fastapi.responses import JSONResponse

Status = Literal["ok", "degraded", "down"]
ORDER = {"ok": 0, "degraded": 1, "down": 2}


@dataclass
class CheckResult:
    status: Status
    detail: str | None = None


CheckFn = Callable[[], Awaitable[CheckResult | bool | None]]


@dataclass
class Check:
    name: str
    fn: CheckFn
    required: bool = True
    timeout_s: float = 1.0


async def _run(check: Check) -> dict:
    start = time.perf_counter()
    try:
        result = await asyncio.wait_for(check.fn(), check.timeout_s)
        if result is None or result is True:
            result = CheckResult("ok")
        elif result is False:
            result = CheckResult("down")
    except TimeoutError:
        result = CheckResult("down", "timeout")
    except Exception:  # noqa: BLE001 - never leak details (HEALTH-004)
        result = CheckResult("down", "error")
    if not check.required and result.status == "down":
        result = CheckResult("degraded", result.detail)
    out = {"status": result.status, "latency_ms": round((time.perf_counter() - start) * 1000)}
    if result.detail:
        out["detail"] = result.detail
    return out


def health_router(service: str, version: str, standards: str, checks: list[Check] | None = None) -> APIRouter:
    router = APIRouter(tags=["health"])
    started = time.monotonic()
    checks = checks or []

    @router.get("/health", include_in_schema=False)
    async def live() -> dict:
        return {"status": "ok"}

    @router.get("/health/ready", include_in_schema=False)
    async def ready() -> JSONResponse:
        results = await asyncio.gather(*(_run(c) for c in checks))
        named = {c.name: r for c, r in zip(checks, results, strict=True)}
        overall = max((r["status"] for r in results), key=ORDER.__getitem__, default="ok")
        body = {
            "status": overall, "service": service, "version": version, "standards": standards,
            "uptime_s": int(time.monotonic() - started),
            "time": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "checks": named,
        }
        return JSONResponse(body, status_code=503 if overall == "down" else 200)

    return router


def models_check(client_factory: Callable[[], object], base_url: str) -> Check:
    """Turnstile readiness without waking compute (HEALTH-003). Reads Turnstile's own standard
    /health/ready; an asleep compute machine is reported as degraded, never down."""

    async def fn() -> CheckResult:
        async with client_factory() as client:  # type: ignore[attr-defined]
            r = await client.get(f"{base_url.rstrip('/')}/health/ready", headers={"x-turnstile-no-wake": "1"})
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        details = {c.get("detail") for c in body.get("checks", {}).values() if isinstance(c, dict)}
        if "compute_asleep" in details:
            return CheckResult("degraded", "compute_asleep")
        if r.status_code == 200 and body.get("status") == "ok":
            return CheckResult("ok")
        return CheckResult("degraded" if r.status_code == 200 else "down", "models_unavailable")

    return Check("models", fn, required=False, timeout_s=1.0)

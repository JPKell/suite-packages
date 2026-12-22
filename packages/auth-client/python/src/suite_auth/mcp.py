"""ToolLocker MCP gateway and per-user delegation verification (AI-005, decision #40).

Every app that exposes `/mcp` tools authenticates ToolLocker on every request (discovery and tool
calls) and verifies ToolLocker's short-lived `X-OWG-On-Behalf-Of` RS256 assertion on every data
call (`tools/call`, `resources/*`, `prompts/get`). Apps never trust caller-supplied `user_id` or
`owner_sub` tool arguments.
"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass
from typing import Annotated, Any

import jwt
from fastapi import Depends, Request
from suite_common import context
from suite_common.errors import SuiteError

from .issuer import Issuer

ON_BEHALF_HEADER = "x-owg-on-behalf-of"
MCP_PURPOSE = "mcp-on-behalf-of"
MCP_ACTOR = "toollocker"
MCP_TTL_SECONDS = 60
TRACE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
DISCOVERY_METHODS = frozenset({"initialize", "notifications/initialized", "ping", "tools/list", "prompts/list"})
FORBIDDEN_IDENTITY_ARGS = frozenset({"user_id", "owner_sub", "caller_sub", "sub"})


@dataclass(frozen=True)
class McpCaller:
    """Verified user identity delegated by ToolLocker for a single MCP data call."""

    sub: str
    trace: str
    actor: str = MCP_ACTOR
    delegated_app: str | None = None


def verify_mcp_gateway(request: Request, *, expected_token: str | None = None) -> None:
    """Verify ToolLocker's gateway bearer credential (`MCP_GATEWAY_TOKEN_FILE`) on `/mcp`.

    Fails closed when no gateway token is configured so `/mcp` is never reachable unauthenticated.
    """
    token = expected_token
    if token is None:
        secret = request.app.state.suite_auth.settings.mcp_gateway_token
        token = secret.get_secret_value() if secret is not None else ""
    token = token.strip()
    if not token:
        raise SuiteError("unauthenticated", "MCP gateway authentication is not configured.")
    authz = request.headers.get("authorization", "")
    if not authz.lower().startswith("bearer "):
        raise SuiteError("unauthenticated", "This MCP endpoint requires ToolLocker authentication.")
    presented = authz[7:].strip()
    if not presented or not secrets.compare_digest(presented, token):
        raise SuiteError("unauthenticated", "This MCP endpoint requires ToolLocker authentication.")


async def verify_mcp_caller(
    request: Request,
    *,
    issuer: Issuer | None = None,
    audience: str | None = None,
    now: int | None = None,
) -> McpCaller:
    """Verify ToolLocker's 60-second `X-OWG-On-Behalf-Of` RS256 JWT and bind `context.user_sub`."""
    raw = request.headers.get(ON_BEHALF_HEADER, "").strip()
    if not raw or len(raw) > 4096:
        raise SuiteError("unauthenticated", "This tool call needs a ToolLocker caller assertion.")

    iss = issuer or request.app.state.suite_auth.issuer
    aud = audience or iss.client_id
    try:
        header = jwt.get_unverified_header(raw)
        if header.get("alg") != "RS256":
            raise ValueError("unsupported alg")
        if header.get("typ") not in (None, "JWT"):
            raise ValueError("unsupported typ")
        kid = header.get("kid")
        keys = await iss._keys()
        if kid and kid not in {k.key_id for k in keys.keys}:
            keys = await iss._keys(force=True)
        key = next(k for k in keys.keys if k.key_id == kid) if kid else keys.keys[0]
        expected_iss = (await iss.meta())["issuer"].rstrip("/")
        claims = jwt.decode(
            raw,
            key=key,
            algorithms=["RS256"],
            audience=aud,
            issuer=expected_iss,
            options={"require": ["exp", "iat", "sub", "aud", "iss"], "verify_exp": False},
        )
    except (IndexError, KeyError, StopIteration, ValueError, jwt.PyJWTError) as exc:
        raise SuiteError("unauthenticated", "The ToolLocker caller assertion is not valid.") from exc

    ts = int(time.time()) if now is None else now
    iat, exp = claims.get("iat"), claims.get("exp")
    act = claims.get("act")
    sub = claims.get("sub")
    trace = claims.get("trace")
    if (
        type(iat) is not int
        or type(exp) is not int
        or exp - iat != MCP_TTL_SECONDS
        or not (iat <= ts < exp)
        or claims.get("purpose") != MCP_PURPOSE
        or not isinstance(act, dict)
        or act.get("sub") != MCP_ACTOR
        or not isinstance(sub, str)
        or not sub.strip()
        or not isinstance(trace, str)
        or not TRACE_RE.fullmatch(trace)
    ):
        raise SuiteError("unauthenticated", "The ToolLocker caller assertion is not valid.")

    nested_act = act.get("act")
    delegated_app = nested_act.get("sub") if isinstance(nested_act, dict) and isinstance(nested_act.get("sub"), str) else None
    context.user_sub.set(sub)
    return McpCaller(sub=sub, trace=trace, actor=MCP_ACTOR, delegated_app=delegated_app)


def reject_identity_override(arguments: dict[str, Any] | None) -> None:
    """Reject tool arguments that try to spoof caller identity."""
    if not arguments:
        return
    bad = sorted(k for k in arguments if k in FORBIDDEN_IDENTITY_ARGS)
    if bad:
        raise SuiteError(
            "bad_request",
            "Caller identity comes from ToolLocker and cannot be passed in tool arguments.",
            details={"fields": bad},
        )


async def mcp_gateway(request: Request) -> None:
    verify_mcp_gateway(request)


async def mcp_caller(request: Request) -> McpCaller:
    verify_mcp_gateway(request)
    return await verify_mcp_caller(request)


McpGateway = Annotated[None, Depends(mcp_gateway)]
"""Dependency that verifies ToolLocker's gateway token on `/mcp` discovery and call routes."""
McpAssertion = Annotated[McpCaller, Depends(mcp_caller)]
"""Dependency that verifies ToolLocker's gateway token and `X-OWG-On-Behalf-Of` user assertion."""

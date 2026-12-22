"""Unit tests for ToolLocker MCP gateway and X-OWG-On-Behalf-Of verification (AI-005)."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Request
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool
from suite_common import SuiteError, SuiteSettings, context, create_app
from suite_common.db import Base, session_factory

from suite_auth import (
    McpAssertion,
    McpGateway,
    SuiteAuth,
    reject_identity_override,
    verify_mcp_caller,
    verify_mcp_gateway,
)

ISS = "https://auth.jpk.sh"


class FakeMcpIssuer:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "k1"
        self.jwks_calls = 0

    def _jwk(self, key: Any, kid: str) -> dict[str, Any]:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        jwk.update(kid=kid, use="sig", alg="RS256")
        return jwk

    def rotate(self, kid: str = "k2") -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = kid

    def assertion(self, overrides: dict[str, Any] | None = None, *, headers: dict[str, Any] | None = None) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISS,
            "aud": "demo",
            "sub": "u_alice",
            "iat": now,
            "exp": now + 60,
            "purpose": "mcp-on-behalf-of",
            "act": {"sub": "toollocker", "act": {"sub": "hermes:default"}},
            "trace": "tr_01abc-9",
        }
        if overrides:
            claims.update(overrides)
        hdr = {"kid": self.kid, "typ": "JWT"}
        if headers:
            hdr.update(headers)
        return jwt.encode(claims, self.key, algorithm="RS256", headers=hdr)

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISS,
                    "authorization_endpoint": f"{ISS}/oauth/authorize",
                    "token_endpoint": f"{ISS}/oauth/token",
                    "jwks_uri": f"{ISS}/oauth/jwks",
                    "userinfo_endpoint": f"{ISS}/oauth/userinfo",
                    "code_challenge_methods_supported": ["S256"],
                },
            )
        if request.url.path == "/oauth/jwks":
            self.jwks_calls += 1
            return httpx.Response(200, json={"keys": [self._jwk(self.key, self.kid)]})
        return httpx.Response(404)


def _build_env(tmp_path, monkeypatch, *, gateway_token: str | None = "gw-secret-token"):
    for k in ("SESSION_SECRET", "OIDC_CLIENT_SECRET", "DATABASE_URL", "SERVICE_TOKEN", "MCP_GATEWAY_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    (tmp_path / "session").write_text("x" * 40 + "\n")
    gw_file = None
    if gateway_token is not None:
        gw_file = tmp_path / "mcp_gateway_token"
        gw_file.write_text(gateway_token + "\n")
    settings = SuiteSettings(
        app_name="demo",
        public_url="https://demo.jpk.sh",
        env="test",
        oidc_client_id="demo",
        session_secret_file=tmp_path / "session",
        mcp_gateway_token_file=gw_file,
    )
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/mcp.sqlite", poolclass=NullPool)

    async def init():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(init())
    fake = FakeMcpIssuer()
    auth = SuiteAuth(settings, session_factory(engine), http=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)))
    app = create_app(settings)
    auth.install(app)

    @app.post("/mcp")
    async def mcp_route(request: Request, _: McpGateway):
        body = await request.json()
        if body.get("method") == "tools/list":
            return {"tools": ["demo_list"]}
        caller = await verify_mcp_caller(request)
        reject_identity_override(body.get("arguments"))
        return {
            "sub": caller.sub,
            "trace": caller.trace,
            "actor": caller.actor,
            "delegated_app": caller.delegated_app,
            "ctx_sub": context.user_sub.get(),
        }

    @app.post("/mcp/direct-dep")
    async def mcp_dep(caller: McpAssertion):
        return {"sub": caller.sub, "trace": caller.trace}

    return TestClient(app, base_url="https://demo.jpk.sh"), fake, auth


def test_mcp_gateway_fails_closed_when_unconfigured(tmp_path, monkeypatch):
    client, fake, _ = _build_env(tmp_path, monkeypatch, gateway_token=None)
    r = client.post("/mcp", json={"method": "tools/list"}, headers={"Authorization": "Bearer anything"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"
    r2 = client.post(
        "/mcp/direct-dep",
        headers={"Authorization": "Bearer anything", "X-OWG-On-Behalf-Of": fake.assertion()},
    )
    assert r2.status_code == 401


def test_mcp_gateway_checks_bearer_for_discovery_and_calls(tmp_path, monkeypatch):
    client, fake, _ = _build_env(tmp_path, monkeypatch)
    # Missing or wrong gateway token rejected even on discovery
    assert client.post("/mcp", json={"method": "tools/list"}).status_code == 401
    assert client.post("/mcp", json={"method": "tools/list"}, headers={"Authorization": "Bearer wrong"}).status_code == 401

    # Discovery works with gateway token only
    ok = client.post("/mcp", json={"method": "tools/list"}, headers={"Authorization": "Bearer gw-secret-token"})
    assert ok.status_code == 200
    assert ok.json() == {"tools": ["demo_list"]}

    # Tool call requires X-OWG-On-Behalf-Of in addition to gateway token
    missing = client.post("/mcp", json={"method": "tools/call"}, headers={"Authorization": "Bearer gw-secret-token"})
    assert missing.status_code == 401

    # Valid gateway token + valid RS256 assertion succeeds and binds context.user_sub
    good = client.post(
        "/mcp",
        json={"method": "tools/call", "arguments": {"query": "notes"}},
        headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": fake.assertion()},
    )
    assert good.status_code == 200
    assert good.json() == {
        "sub": "u_alice",
        "trace": "tr_01abc-9",
        "actor": "toollocker",
        "delegated_app": "hermes:default",
        "ctx_sub": "u_alice",
    }

    # McpAssertion dependency verifies both gateway token and caller assertion
    assert client.post("/mcp/direct-dep", headers={"X-OWG-On-Behalf-Of": fake.assertion()}).status_code == 401
    dep_ok = client.post(
        "/mcp/direct-dep",
        headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": fake.assertion()},
    )
    assert dep_ok.status_code == 200
    assert dep_ok.json() == {"sub": "u_alice", "trace": "tr_01abc-9"}


def test_mcp_caller_refetches_jwks_on_unknown_kid(tmp_path, monkeypatch):
    client, fake, auth = _build_env(tmp_path, monkeypatch)
    r1 = client.post(
        "/mcp/direct-dep",
        headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": fake.assertion()},
    )
    assert r1.status_code == 200 and fake.jwks_calls == 1

    # Force cache cooldown past 30s and rotate signing key
    auth.issuer._jwks_at -= 60
    fake.rotate("k2")
    r2 = client.post(
        "/mcp/direct-dep",
        headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": fake.assertion()},
    )
    assert r2.status_code == 200 and fake.jwks_calls == 2


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://evil.example"},
        {"aud": "other-app"},
        {"purpose": "access"},
        {"act": {"sub": "not-toollocker"}},
        {"act": "toollocker"},
        {"sub": ""},
        {"trace": "bad trace with spaces"},
        {"iat": int(time.time()) - 120, "exp": int(time.time()) - 60},  # expired
        {"iat": int(time.time()) + 10, "exp": int(time.time()) + 70},  # future
        {"iat": int(time.time()), "exp": int(time.time()) + 120},  # wrong TTL (must be 60s)
    ],
)
def test_mcp_caller_rejects_invalid_claims(tmp_path, monkeypatch, overrides):
    client, fake, _ = _build_env(tmp_path, monkeypatch)
    tok = fake.assertion(overrides)
    r = client.post(
        "/mcp/direct-dep",
        headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": tok},
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"


def test_mcp_caller_rejects_tampered_signature_and_bad_typ(tmp_path, monkeypatch):
    client, fake, _ = _build_env(tmp_path, monkeypatch)
    tok = fake.assertion()
    tampered = tok[:-4] + ("AAAA" if not tok.endswith("AAAA") else "BBBB")
    assert (
        client.post(
            "/mcp/direct-dep",
            headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": tampered},
        ).status_code
        == 401
    )
    bad_typ = fake.assertion(headers={"typ": "at+jwt"})
    assert (
        client.post(
            "/mcp/direct-dep",
            headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": bad_typ},
        ).status_code
        == 401
    )


def test_reject_identity_override(tmp_path, monkeypatch):
    client, fake, _ = _build_env(tmp_path, monkeypatch)
    r = client.post(
        "/mcp",
        json={"method": "tools/call", "arguments": {"user_id": "u_bob", "query": "secret"}},
        headers={"Authorization": "Bearer gw-secret-token", "X-OWG-On-Behalf-Of": fake.assertion()},
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "bad_request"
    assert r.json()["error"]["details"]["fields"] == ["user_id"]

    reject_identity_override({"limit": 10})
    with pytest.raises(SuiteError):
        reject_identity_override({"owner_sub": "u_bob"})


def test_verify_mcp_gateway_explicit_token_override(tmp_path, monkeypatch):
    # Direct unit test of explicit token override helper
    from starlette.requests import Request as StarletteRequest

    req = StarletteRequest(
        {
            "type": "http",
            "method": "POST",
            "path": "/mcp",
            "headers": [(b"authorization", b"Bearer explicit-tok")],
        }
    )
    verify_mcp_gateway(req, expected_token="explicit-tok")
    with pytest.raises(SuiteError):
        verify_mcp_gateway(req, expected_token="other-tok")

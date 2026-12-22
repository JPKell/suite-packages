import asyncio
import json
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool
from suite_common import SuiteSettings, create_app
from suite_common.db import Base, session_factory

from suite_auth import AdminUser, CurrentUser, SuiteAuth, UserToken
from suite_auth.fastapi import _safe_return

ISS = "https://auth.jpk.sh"


class FakeIssuer:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        self.jwk.update(kid="k1", use="sig", alg="RS256")
        self.codes, self.refreshes, self.spent = {}, 0, set()
        self.groups = ["users"]

    def id_token(self, nonce):
        now = int(time.time())
        return jwt.encode(
            {
                "iss": ISS,
                "aud": "demo",
                "sub": "u_1",
                "iat": now,
                "exp": now + 300,
                "nonce": nonce,
                "name": "Pat",
                "email": "pat@jpk.sh",
                "groups": self.groups,
            },
            self.key,
            "RS256",
            headers={"kid": "k1"},
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISS,
                    "authorization_endpoint": f"{ISS}/oauth/authorize",
                    "token_endpoint": f"{ISS}/oauth/token",
                    "jwks_uri": f"{ISS}/oauth/jwks",
                    "userinfo_endpoint": f"{ISS}/oauth/userinfo",
                    "end_session_endpoint": f"{ISS}/oauth/end-session",
                    "code_challenge_methods_supported": ["S256"],
                },
            )
        if p == "/oauth/jwks":
            return httpx.Response(200, json={"keys": [self.jwk]})
        if p == "/oauth/token":
            form = parse_qs(request.content.decode())
            if form["grant_type"] == ["authorization_code"]:
                nonce = self.codes.pop(form["code"][0], None)
                if nonce is None or not form.get("code_verifier"):
                    return httpx.Response(400, json={"error": "invalid_grant"})
                return httpx.Response(
                    200,
                    json={
                        "access_token": "at-1",
                        "expires_in": 300,
                        "refresh_token": "rt-1",
                        "id_token": self.id_token(nonce),
                        "token_type": "Bearer",
                    },
                )
            rt = form["refresh_token"][0]
            if rt in self.spent:
                return httpx.Response(400, json={"error": "invalid_grant"})
            self.spent.add(rt)
            self.refreshes += 1
            return httpx.Response(
                200, json={"access_token": f"at-{self.refreshes + 1}", "expires_in": 300, "refresh_token": f"rt-{self.refreshes + 1}"}
            )
        if p == "/oauth/userinfo":
            if request.headers.get("authorization") == "Bearer good-app-token":
                return httpx.Response(200, json={"sub": "u_2", "groups": ["demo-admin"]})
            return httpx.Response(401, json={"error": "invalid_token"})
        return httpx.Response(404)


@pytest.fixture
def env(tmp_path, monkeypatch):
    for k in ("SESSION_SECRET", "OIDC_CLIENT_SECRET", "DATABASE_URL", "SERVICE_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    (tmp_path / "session").write_text("x" * 40 + "\n")
    (tmp_path / "client").write_text("client-secret")
    settings = SuiteSettings(
        app_name="demo",
        public_url="https://demo.jpk.sh",
        env="test",
        oidc_client_id="demo",
        session_secret_file=tmp_path / "session",
        oidc_client_secret_file=tmp_path / "client",
    )
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/db.sqlite", poolclass=NullPool)

    async def init():
        async with engine.begin() as c:
            await c.run_sync(Base.metadata.create_all)

    asyncio.run(init())
    fake = FakeIssuer()
    auth = SuiteAuth(settings, session_factory(engine), http=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)))
    app = create_app(settings)
    auth.install(app)

    @app.get("/api/v1/me")
    async def me(user: CurrentUser):
        return {"sub": user.sub, "via": user.via}

    @app.post("/api/v1/things")
    async def make(user: CurrentUser):
        return {"ok": True}

    @app.get("/api/v1/admin")
    async def admin(user: AdminUser):
        return {"ok": True}

    @app.get("/api/v1/token")
    async def token(_: CurrentUser, tok: UserToken):
        return {"token": tok}

    client = TestClient(app, base_url="https://demo.jpk.sh", follow_redirects=False)
    return client, fake, auth


def sign_in(client, fake, return_to="/notes"):
    r = client.get(f"/auth/login?return_to={return_to}")
    assert r.status_code == 302
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["code_challenge_method"] == ["S256"] and q["response_type"] == ["code"]
    fake.codes["code-1"] = q["nonce"][0]
    return client.get(f"/auth/callback?code=code-1&state={q['state'][0]}&iss={ISS}")


def test_full_sign_in_and_session(env):
    client, fake, _ = env
    assert client.get("/api/v1/me").json()["error"]["code"] == "unauthenticated"
    r = sign_in(client, fake)
    assert r.status_code == 302 and r.headers["location"] == "/notes"
    cookie = r.headers["set-cookie"]
    assert "__Host-session=" in cookie and "HttpOnly" in cookie and "Secure" in cookie and "samesite=lax" in cookie.lower()
    s = client.get("/auth/session").json()
    assert s["user"]["sub"] == "u_1" and s["user"]["is_admin"] is False and s["csrf_token"]
    assert client.get("/api/v1/me").json() == {"sub": "u_1", "via": "session"}


def test_csrf_required_on_unsafe(env):
    client, fake, _ = env
    sign_in(client, fake)
    r = client.post("/api/v1/things")
    assert r.status_code == 403 and r.json()["error"]["details"]["reason"] == "csrf"
    csrf = client.get("/auth/session").json()["csrf_token"]
    assert client.post("/api/v1/things", headers={"x-csrf-token": csrf}).json() == {"ok": True}


def test_bad_state_rejected(env):
    client, fake, _ = env
    client.get("/auth/login")
    fake.codes["code-1"] = "n"
    r = client.get("/auth/callback?code=code-1&state=forged")
    assert r.headers["location"] == "/?auth_error=sign_in_expired"


def test_admin_by_group_and_bearer(env):
    client, fake, _ = env
    sign_in(client, fake)
    assert client.get("/api/v1/admin").status_code == 403
    other = TestClient(client.app, base_url="https://demo.jpk.sh")
    assert other.get("/api/v1/admin", headers={"authorization": "Bearer good-app-token"}).json() == {"ok": True}
    assert other.get("/api/v1/me", headers={"authorization": "Bearer bad"}).status_code == 401


def test_refresh_is_serialised(env):
    client, fake, auth = env
    sign_in(client, fake)

    # make the stored token expire, then call the token endpoint many times at once
    async def expire():
        from sqlalchemy import select

        from suite_auth.sessions import SessionRow

        async with auth.store.factory() as db, db.begin():
            row = (await db.execute(select(SessionRow))).scalar_one()
            raw = auth.store.sealer.open(row.tokens)
            raw["expires_at"] = 0
            row.tokens = auth.store.sealer.seal(raw)

    asyncio.run(expire())
    from concurrent.futures import ThreadPoolExecutor

    with client, ThreadPoolExecutor(8) as pool:  # `with client` = one event loop, like one uvicorn worker
        results = list(pool.map(lambda _: client.get("/api/v1/token").json(), range(8)))
    assert fake.refreshes == 1
    assert {r["token"] for r in results} == {"at-2"}


def test_logout(env):
    client, fake, _ = env
    sign_in(client, fake)
    csrf = client.get("/auth/session").json()["csrf_token"]
    r = client.post("/auth/logout", headers={"x-csrf-token": csrf})
    assert r.json()["redirect"].startswith(f"{ISS}/oauth/end-session?")
    assert client.get("/auth/session").status_code == 401


def test_open_redirect_blocked():
    for bad in ("https://evil.com", "//evil.com", "/\\evil.com", "evil"):
        assert _safe_return(bad) == "/"
    assert _safe_return("/notes?x=1") == "/notes?x=1"


def test_issuer_trusts_public_authorities_and_the_suite_ca(tmp_path):
    # auth.jpk.sh has a public certificate; trusting only the suite CA broke sign-in (Jot pilot).
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    from suite_auth.fastapi import issuer_tls_context

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Suite CA")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    ca = tmp_path / "ca.crt"
    ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    system = ssl.create_default_context().cert_store_stats()["x509_ca"]
    with_ca = issuer_tls_context(SuiteSettings(app_name="t", public_url="https://t.jpk.sh", oidc_client_id="t", suite_ca_file=ca))
    assert with_ca.cert_store_stats()["x509_ca"] == system + 1
    assert with_ca.verify_mode == ssl.CERT_REQUIRED and with_ca.check_hostname


def test_silent_sign_in_when_signed_in_at_the_issuer(env):
    # AUTH-010: prompt=none goes to the issuer and comes back signed in, with no page shown.
    client, fake, _ = env
    r = client.get("/auth/login?return_to=/notes&prompt=none")
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["prompt"] == ["none"]
    fake.codes["code-1"] = q["nonce"][0]
    r = client.get(f"/auth/callback?code=code-1&state={q['state'][0]}&iss={ISS}")
    assert r.headers["location"] == "/notes" and "__Host-session=" in r.headers["set-cookie"]


def test_silent_sign_in_without_issuer_session_returns_quietly(env):
    client, _, _ = env
    r = client.get("/auth/login?return_to=/notes&prompt=none")
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    r = client.get(f"/auth/callback?error=login_required&state={state}")
    assert r.status_code == 302 and r.headers["location"] == "/notes"  # no auth_error
    assert "__Host-session=" not in r.headers.get("set-cookie", "")


def test_login_required_is_an_error_for_a_normal_or_forged_sign_in(env):
    client, _, _ = env
    r = client.get("/auth/login?return_to=/notes")  # not silent
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    assert "auth_error" in client.get(f"/auth/callback?error=login_required&state={state}").headers["location"]
    client.get("/auth/login?prompt=none")
    assert "auth_error" in client.get("/auth/callback?error=login_required&state=forged").headers["location"]


def test_only_prompt_none_is_passed_on(env):
    client, _, _ = env
    r = client.get("/auth/login?prompt=consent")
    assert "prompt" not in parse_qs(urlsplit(r.headers["location"]).query)

import json
from typing import Annotated

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from pydantic import BaseModel

from suite_common import STANDARDS_VERSION, Check, CheckResult, NotFound, Page, PageParams, SuiteSettings, create_app, page_params
from suite_common.pagination import encode_cursor
from suite_common.testing import assert_no_secrets_logged


class Thing(BaseModel):
    name: str


def build(settings, checks=None, tmp_web=None):
    app = create_app(settings, checks=checks, web_dir=tmp_web)

    @app.get("/api/v1/things/{thing_id}")
    async def get_thing(thing_id: str):
        raise NotFound(thing_id=thing_id)

    @app.post("/api/v1/things")
    async def make(thing: Thing):
        return thing

    @app.get("/api/v1/things")
    async def list_things(params: Annotated[PageParams, Depends(page_params)]) -> Page[Thing]:
        return Page(items=[Thing(name="a")], next_cursor=encode_cursor({"after": "a"}))

    @app.get("/api/v1/boom")
    async def boom():
        raise RuntimeError("Bearer eyJabcdefghij.eyJabcdefghij.sigsigsigsig leaked?")

    return app


def test_error_shape_and_request_id(settings):
    c = TestClient(build(settings))
    r = c.get("/api/v1/things/x1", headers={"x-request-id": "0193b7e0-0000-7000-8000-000000000001"})
    assert r.status_code == 404
    assert r.headers["x-request-id"] == "0193b7e0-0000-7000-8000-000000000001"
    assert r.json() == {
        "error": {
            "code": "not_found",
            "message": "That does not exist or you cannot see it.",
            "details": {"thing_id": "x1"},
            "request_id": "0193b7e0-0000-7000-8000-000000000001",
        }
    }


def test_validation_and_unknown_route_use_shape(settings):
    c = TestClient(build(settings))
    r = c.post("/api/v1/things", json={})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
    assert r.json()["error"]["details"]["fields"][0]["loc"] == ["body", "name"]
    r = c.get("/api/v1/nope")
    assert r.status_code == 404 and "detail" not in r.json()


def test_unhandled_error_is_internal_and_hides_detail(settings):
    c = TestClient(build(settings), raise_server_exceptions=False)
    r = c.get("/api/v1/boom")
    assert r.status_code == 500 and r.json()["error"]["code"] == "internal"
    assert "Bearer" not in r.text


def test_security_headers(settings):
    r = TestClient(build(settings)).get("/health")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "strict-transport-security" not in r.headers  # not in test env


def test_pagination_limits(settings):
    c = TestClient(build(settings))
    assert c.get("/api/v1/things?limit=500").status_code == 422
    body = c.get("/api/v1/things").json()
    assert set(body) == {"items", "next_cursor", "total"}
    assert c.get("/api/v1/things?cursor=%%%").json()["error"]["code"] == "bad_request"


def test_health_shapes(settings):
    async def db():
        return True

    async def models():
        return CheckResult("degraded", "compute_asleep")

    async def broken():
        raise RuntimeError("password=hunter2 at 10.0.0.5")

    c = TestClient(build(settings, [Check("database", db), Check("models", models, required=False)]))
    assert c.get("/health").json() == {"status": "ok"}
    r = c.get("/health/ready")
    body = r.json()
    assert r.status_code == 200 and body["status"] == "degraded"
    assert body["service"] == "demo" and body["standards"] == STANDARDS_VERSION
    assert body["checks"]["models"]["detail"] == "compute_asleep"
    r = TestClient(build(settings, [Check("database", broken)])).get("/health/ready")
    assert r.status_code == 503 and "hunter2" not in r.text and "10.0.0.5" not in r.text


def test_body_limit(settings):
    app = create_app(settings, max_body_bytes=10)

    @app.post("/api/v1/echo")
    async def echo(thing: Thing):
        return thing

    r = TestClient(app).post("/api/v1/echo", json={"name": "x" * 100})
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


def test_access_log_line_has_suite_fields(settings, capsys):
    c = TestClient(build(settings))
    c.get("/api/v1/things/abc")
    lines = [json.loads(l) for l in capsys.readouterr().out.splitlines() if l.startswith("{")]
    req = next(l for l in lines if l["event"] == "http.request")
    for field in ("time", "level", "service", "version", "env", "msg", "request_id", "route", "method", "status", "duration_ms"):
        assert field in req
    assert req["route"] == "/api/v1/things/{thing_id}" and req["status"] == 404


def test_spa_fallback(settings, tmp_path):
    web = tmp_path / "web"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<!doctype html><div id=root></div>")
    (web / "assets" / "a.js").write_text("console.log(1)")
    c = TestClient(build(settings, tmp_web=web))
    assert "root" in c.get("/notes/123").text
    assert c.get("/assets/a.js").status_code == 200
    assert c.get("/api/v1/unknown").json()["error"]["code"] == "not_found"
    assert c.get("/../../etc/passwd").status_code in (200, 404)
    assert "root" in c.get("/%2e%2e/%2e%2e/etc/passwd").text


def test_no_secrets_logged():
    assert_no_secrets_logged()


def test_plain_secret_env_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("SESSION_SECRET", "abc")
    with pytest.raises(ValueError, match="_FILE"):
        SuiteSettings(app_name="demo", public_url="https://demo.jpk.sh", env="test")
    monkeypatch.delenv("SESSION_SECRET")
    monkeypatch.setenv("DEMO_API_KEY", "abc")
    with pytest.raises(ValueError, match="DEMO_API_KEY"):
        SuiteSettings(app_name="demo", public_url="https://demo.jpk.sh", env="test")
    monkeypatch.delenv("DEMO_API_KEY")
    f = tmp_path / "s"
    f.write_text("from-file\n")
    s = SuiteSettings(app_name="demo", public_url="https://demo.jpk.sh", env="test", session_secret_file=f, mcp_gateway_token_file=f)
    assert s.session_secret.get_secret_value() == "from-file"
    assert s.mcp_gateway_token.get_secret_value() == "from-file"
    monkeypatch.setenv("MCP_GATEWAY_TOKEN", "plain")
    with pytest.raises(ValueError, match="MCP_GATEWAY_TOKEN"):
        SuiteSettings(app_name="demo", public_url="https://demo.jpk.sh", env="test")
    monkeypatch.delenv("MCP_GATEWAY_TOKEN")


def test_csp_extra_adds_one_directive_and_keeps_the_rest(settings):
    from suite_common.app import create_app

    r = TestClient(create_app(settings, csp_extra={"style-src-attr": "'unsafe-inline'"})).get("/health")
    csp = r.headers["content-security-policy"]
    assert "style-src-attr 'unsafe-inline'" in csp
    assert "style-src 'self'" in csp and "img-src 'self' data: blob:" in csp and "frame-ancestors 'none'" in csp


def test_csp_extra_rejects_injection():
    import pytest

    from suite_common.middleware import build_csp

    with pytest.raises(ValueError):
        build_csp({"img-src": "'self'; script-src *"})


def test_style_nonce_is_fresh_per_page_and_written_into_index(settings, tmp_path):
    from suite_common.app import create_app, mount_spa

    (tmp_path / "index.html").write_text('<meta name="csp-nonce" content="__CSP_NONCE__">')
    app = create_app(settings, style_nonce=True)
    mount_spa(app, tmp_path)
    c = TestClient(app)
    seen = set()
    for _ in range(2):
        r = c.get("/notes/1")
        nonce = r.text.split('content="')[1].split('"')[0]
        assert nonce and nonce != "__CSP_NONCE__" and nonce not in seen
        assert f"style-src-elem 'self' 'nonce-{nonce}'" in r.headers["content-security-policy"]
        assert "style-src 'self'" in r.headers["content-security-policy"]
        seen.add(nonce)


def test_no_style_nonce_by_default(settings, tmp_path):
    from suite_common.app import create_app, mount_spa

    (tmp_path / "index.html").write_text('<meta name="csp-nonce" content="__CSP_NONCE__">')
    app = create_app(settings)
    mount_spa(app, tmp_path)
    r = TestClient(app).get("/")
    assert "style-src-elem" not in r.headers["content-security-policy"] and 'content=""' in r.text


def test_browser_navigation_gets_formatted_error_page_and_api_gets_json(settings):
    from suite_common import SuiteError, error_response

    app = create_app(settings)

    @app.get("/maintenance")
    async def maintenance():
        return error_response("dependency_unavailable", "Email Desk is being updated. Try again shortly.", 503)

    @app.get("/forbidden-page")
    async def forbidden_page():
        raise SuiteError("forbidden", "You cannot open <this> page.")

    @app.get("/api/v1/maintenance")
    async def api_maintenance():
        return error_response("dependency_unavailable", "Email Desk is being updated. Try again shortly.", 503)

    c = TestClient(app)
    browser = {"accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}

    # Browser navigation to a non-API path receives the formatted HTML error page (UI-007).
    r = c.get("/maintenance", headers={**browser, "x-request-id": "0193b7e0-0000-7000-8000-000000000002"})
    assert r.status_code == 503
    assert r.headers["content-type"].startswith("text/html")
    assert "Email Desk is being updated. Try again shortly." in r.text
    assert "Temporarily unavailable" in r.text
    assert "0193b7e0-0000-7000-8000-000000000002" in r.text
    assert "sha256-" in r.headers["content-security-policy"]
    assert "Accept" in r.headers["vary"]
    assert r.headers["cache-control"] == "no-store"

    # Special characters in error messages are escaped.
    r_esc = c.get("/forbidden-page", headers=browser)
    assert r_esc.status_code == 403
    assert r_esc.headers["content-type"].startswith("text/html")
    assert "&lt;this&gt;" in r_esc.text
    assert "<this>" not in r_esc.text

    # API paths ALWAYS return JSON (API-003), even when opened in a browser.
    r_api = c.get("/api/v1/maintenance", headers=browser)
    assert r_api.status_code == 503
    assert r_api.headers["content-type"].startswith("application/json")
    assert r_api.json()["error"]["code"] == "dependency_unavailable"

    # Non-HTML clients (*/* or application/json) still receive JSON on non-API paths.
    r_curl = c.get("/maintenance", headers={"accept": "*/*"})
    assert r_curl.status_code == 503
    assert r_curl.headers["content-type"].startswith("application/json")
    assert r_curl.json()["error"]["code"] == "dependency_unavailable"

    r_json = c.get("/maintenance", headers={"accept": "application/json, text/html;q=0.5"})
    assert r_json.status_code == 503
    assert r_json.headers["content-type"].startswith("application/json")


def test_outer_middleware_error_response_with_explicit_request(settings):
    from suite_common.errors import error_response

    app = create_app(settings)

    @app.middleware("http")
    async def maint(request, call_next):
        return error_response(
            "dependency_unavailable",
            "Email Desk is being updated. Try again shortly.",
            503,
            request=request,
            app_name="Email Desk",
        )

    c = TestClient(app)
    r = c.get("/", headers={"accept": "text/html"})
    assert r.status_code == 503
    assert r.headers["content-type"].startswith("text/html")
    assert "Email Desk" in r.text
    assert "Email Desk is being updated. Try again shortly." in r.text
    assert "nosniff" in r.headers["x-content-type-options"]

    r_api = c.get("/api/v1/inbox", headers={"accept": "text/html"})
    assert r_api.status_code == 503
    assert r_api.headers["content-type"].startswith("application/json")

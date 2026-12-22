"""FastAPI wiring: /auth routes and the dependencies every route uses."""

import asyncio
import secrets
import ssl
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Annotated, Any
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from suite_common import context
from suite_common.errors import Forbidden, SuiteError
from suite_common.settings import SuiteSettings

from .crypto import Sealer
from .issuer import Issuer, IssuerError
from .sessions import Session, SessionStore

SESSION_COOKIE = "__Host-session"
# Issuer answers to prompt=none that mean "not signed in here (or not yet allowed)" (OIDC Core 3.1.2.6).
SILENT_NO_SESSION = {"login_required", "consent_required", "interaction_required", "account_selection_required"}
LOGIN_COOKIE = "__Host-login"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def issuer_tls_context(settings: SuiteSettings) -> ssl.SSLContext:
    """Trust for the sign-in server: the public authorities plus the suite CA. auth.jpk.sh has a
    public (Let's Encrypt) certificate, so the suite CA alone cannot verify it. No client
    certificate: the issuer is not an internal service."""
    ctx = ssl.create_default_context()
    if settings.suite_ca_file is not None:
        ctx.load_verify_locations(cafile=str(settings.suite_ca_file))
    return ctx


@dataclass
class SuiteUser:
    sub: str
    name: str | None = None
    email: str | None = None
    groups: list[str] = field(default_factory=list)
    via: str = "session"  # "session" (browser) or "bearer" (another app, for a person)

    def is_admin(self, app_name: str) -> bool:
        return "admins" in self.groups or f"{app_name}-admin" in self.groups

    @classmethod
    def from_claims(cls, c: dict[str, Any], via: str = "session") -> "SuiteUser":
        groups = c.get("groups") or []
        return cls(
            sub=c["sub"],
            name=c.get("name") or c.get("preferred_username"),
            email=c.get("email"),
            groups=list(groups) if isinstance(groups, (list, tuple)) else str(groups).split(),
            via=via,
        )


class SuiteAuth:
    """Create once at start: `auth = SuiteAuth(settings, session_factory)`; then `auth.install(app)`."""

    def __init__(self, settings: SuiteSettings, factory: async_sessionmaker[AsyncSession], http: httpx.AsyncClient | None = None) -> None:
        if not settings.oidc_client_id:
            raise RuntimeError("OIDC_CLIENT_ID is required")
        if settings.session_secret is None:
            raise RuntimeError("SESSION_SECRET_FILE is required")
        self.settings = settings
        secret = settings.session_secret.get_secret_value()
        self.store = SessionStore(factory, Sealer(secret, "session-tokens"))
        self.login_sealer = Sealer(secret, "login-state")
        public = str(settings.public_url).rstrip("/")
        self.public_url = public
        self.issuer = Issuer(
            issuer=str(settings.oidc_issuer).rstrip("/"),
            client_id=settings.oidc_client_id,
            client_secret=settings.oidc_client_secret.get_secret_value() if settings.oidc_client_secret else None,
            redirect_uri=f"{public}/auth/callback",
            scopes=settings.oidc_scopes,
            http=http or httpx.AsyncClient(timeout=10, verify=issuer_tls_context(settings)),
        )
        self._locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    # ---------- dependencies ----------
    async def session(self, request: Request) -> Session:
        sid = request.cookies.get(SESSION_COOKIE)
        session = await self.store.get(sid) if sid else None
        if session is None:
            raise SuiteError("unauthenticated")
        if request.method in UNSAFE:  # AUTH-006
            sent = request.headers.get("x-csrf-token", "")
            if not secrets.compare_digest(sent, session.csrf):
                raise SuiteError(
                    "forbidden",
                    "This request was refused because it was missing its safety token. Reload the page and try again.",
                    details={"reason": "csrf"},
                )
        context.user_sub.set(session.sub)
        request.state.suite_session = session
        return session

    async def user(self, request: Request) -> SuiteUser:
        """A signed-in person: browser session, or a Bearer token from another suite app (AUTH-008)."""
        authz = request.headers.get("authorization", "")
        if authz.lower().startswith("bearer "):
            info = await self.issuer.userinfo(authz[7:].strip())
            context.user_sub.set(info["sub"])
            return SuiteUser.from_claims(info, via="bearer")
        return SuiteUser.from_claims((await self.session(request)).claims)

    async def admin(self, request: Request) -> SuiteUser:
        u = await self.user(request)
        if not u.is_admin(self.settings.app_name):
            raise Forbidden()
        return u

    async def access_token(self, request: Request) -> str:
        """The person's current access token, for calls to other apps and models. Refreshes
        server-side, one refresh per session at a time (AUTH-007)."""
        authz = request.headers.get("authorization", "")
        if authz.lower().startswith("bearer "):
            return authz[7:].strip()  # forward the caller's token unchanged
        session: Session = getattr(request.state, "suite_session", None) or await self.session(request)
        if not session.tokens.expiring():
            return session.tokens.access_token
        async with self._locks[session.id_hash]:
            try:
                tokens = await self.store.refresh_tokens(session.id_hash, self.issuer.refresh)
            except IssuerError:
                await self.store.delete(session.id_hash)
                raise
            finally:
                if not self._locks[session.id_hash].locked():
                    self._locks.pop(session.id_hash, None)
        if tokens is None:
            raise SuiteError("unauthenticated")
        session.tokens = tokens
        return tokens.access_token

    # ---------- routes ----------
    def router(self) -> APIRouter:
        r = APIRouter(prefix="/auth", tags=["auth"])
        secure_cookie = {"httponly": True, "secure": True, "samesite": "lax", "path": "/"}

        @r.get("/login", include_in_schema=False)
        async def login(return_to: str = "/", prompt: str | None = None) -> RedirectResponse:
            # AUTH-010: `prompt=none` asks the issuer without showing anything; see callback.
            silent = prompt == "none"
            verifier, challenge = _pkce()
            state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
            url = await self.issuer.authorize_url(state, nonce, challenge, prompt="none" if silent else None)
            resp = RedirectResponse(url, status_code=302)
            pending = {"s": state, "n": nonce, "v": verifier, "r": _safe_return(return_to), "q": silent}
            sealed = self.login_sealer.seal(pending)
            resp.set_cookie(LOGIN_COOKIE, sealed, max_age=600, **secure_cookie)
            return resp

        @r.get("/callback", include_in_schema=False)
        async def callback(
            request: Request, code: str | None = None, state: str | None = None, error: str | None = None, iss: str | None = None
        ) -> Response:
            pending = self.login_sealer.open(request.cookies.get(LOGIN_COOKIE, "")) or {}
            ours = bool(state and pending and secrets.compare_digest(state, pending.get("s", "")))
            if error and ours and pending.get("q") and error in SILENT_NO_SESSION:
                # A quiet check found no sign-in at the issuer: back where the person was, signed
                # out, with no error. The browser package does not try again in this tab.
                resp = RedirectResponse(pending.get("r", "/"), status_code=302)
                resp.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True)
                return resp
            if error:
                return _back_to_start("sign_in_cancelled" if error == "access_denied" else "sign_in_failed")
            if not code or not state or not pending or not secrets.compare_digest(state, pending.get("s", "")):
                return _back_to_start("sign_in_expired")
            if iss is not None and iss.rstrip("/") != self.issuer.issuer:  # RFC 9207 mix-up defence
                return _back_to_start("sign_in_failed")
            tokens = await self.issuer.exchange(code, pending["v"])
            if not tokens.id_token:
                return _back_to_start("sign_in_failed")
            claims = await self.issuer.verify_id_token(tokens.id_token, pending["n"])
            keep = {k: claims[k] for k in ("sub", "name", "preferred_username", "email", "groups", "auth_time", "amr") if k in claims}
            sid, _ = await self.store.create(keep, tokens)
            resp = RedirectResponse(pending.get("r", "/"), status_code=302)
            resp.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True)
            resp.set_cookie(SESSION_COOKIE, sid, max_age=30 * 86400, **secure_cookie)
            return resp

        @r.get("/session")
        async def session_info(session: Annotated[Session, Depends(self.session)]) -> dict[str, Any]:
            user = SuiteUser.from_claims(session.claims)
            return {
                "user": {
                    "sub": user.sub,
                    "name": user.name,
                    "email": user.email,
                    "groups": user.groups,
                    "is_admin": user.is_admin(self.settings.app_name),
                },
                "csrf_token": session.csrf,
                "expires_at": session.expires_at.isoformat(),
            }

        @r.post("/logout")
        async def logout(session: Annotated[Session, Depends(self.session)]) -> JSONResponse:
            await self.store.delete(session.id_hash)
            url = await self.issuer.end_session_url(session.tokens.id_token, f"{self.public_url}/")
            resp = JSONResponse({"redirect": url})
            resp.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True)
            return resp

        return r

    def install(self, app: FastAPI) -> None:
        app.include_router(self.router())
        app.state.suite_auth = self


def _pkce() -> tuple[str, str]:
    from .issuer import pkce_pair

    return pkce_pair()


def _safe_return(path: str) -> str:
    """Only same-origin paths, so /auth/login cannot be used as an open redirect."""
    parts = urlsplit(path)
    if parts.scheme or parts.netloc or not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    return path


def _back_to_start(reason: str) -> RedirectResponse:
    return RedirectResponse(f"/?auth_error={reason}", status_code=302)


# ---------- module-level dependencies (use after auth.install(app)) ----------
def _auth(request: Request) -> SuiteAuth:
    return request.app.state.suite_auth


async def current_user(request: Request) -> SuiteUser:
    return await _auth(request).user(request)


async def admin_user(request: Request) -> SuiteUser:
    return await _auth(request).admin(request)


async def user_token(request: Request) -> str:
    return await _auth(request).access_token(request)


CurrentUser = Annotated[SuiteUser, Depends(current_user)]
"""A signed-in person (session or forwarded Bearer token): `async def route(user: CurrentUser)`."""
AdminUser = Annotated[SuiteUser, Depends(admin_user)]
"""A person in `<app>-admin` or `admins`."""
UserToken = Annotated[str, Depends(user_token)]
"""The person's access token, refreshed if needed, for calls to other apps and models."""

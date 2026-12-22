"""OIDC client for the openWeightGym issuer: discovery, JWKS, PKCE, code exchange, refresh, userinfo."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from suite_common.errors import DependencyUnavailable, SuiteError


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


@dataclass
class TokenSet:
    access_token: str
    expires_at: float
    refresh_token: str | None = None
    id_token: str | None = None
    scope: str = ""

    @classmethod
    def from_response(cls, body: dict[str, Any], previous_refresh: str | None = None) -> TokenSet:
        return cls(access_token=body["access_token"], expires_at=time.time() + int(body.get("expires_in", 300)),
                   refresh_token=body.get("refresh_token", previous_refresh), id_token=body.get("id_token"),
                   scope=body.get("scope", ""))

    def expiring(self, margin_s: int = 30) -> bool:
        return time.time() > self.expires_at - margin_s


class IssuerError(SuiteError):
    """The issuer refused (invalid_grant and similar). The app session must end."""

    def __init__(self, error: str) -> None:
        super().__init__("unauthenticated", "Your sign-in has ended. Sign in again.", details={"reason": error})
        self.error = error


@dataclass
class Issuer:
    issuer: str
    client_id: str
    client_secret: str | None
    redirect_uri: str
    scopes: str
    http: httpx.AsyncClient
    _meta: dict[str, Any] | None = None
    _jwks: jwt.PyJWKSet | None = None
    _jwks_at: float = 0
    _userinfo_cache: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)

    async def meta(self) -> dict[str, Any]:
        if self._meta is None:
            body = await self._get_json(f"{self.issuer.rstrip('/')}/.well-known/openid-configuration")
            if body.get("issuer") != self.issuer.rstrip("/") and body.get("issuer") != self.issuer:
                raise DependencyUnavailable("issuer", "The sign-in service answered with the wrong identity.")
            if "S256" not in body.get("code_challenge_methods_supported", []):
                raise DependencyUnavailable("issuer", "The sign-in service does not support PKCE.")
            self._meta = body
        return self._meta

    async def _get_json(self, url: str, **kw: Any) -> dict[str, Any]:
        try:
            r = await self.http.get(url, **kw)
        except httpx.HTTPError as exc:
            raise DependencyUnavailable("issuer", "Sign-in is not available right now. Try again shortly.") from exc
        if r.status_code >= 500:
            raise DependencyUnavailable("issuer", "Sign-in is not available right now. Try again shortly.")
        if r.status_code in (401, 403):
            raise IssuerError("invalid_token")
        r.raise_for_status()
        return r.json()

    async def authorize_url(self, state: str, nonce: str, challenge: str, prompt: str | None = None) -> str:
        m = await self.meta()
        q = {"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri, "scope": self.scopes,
             "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
        if prompt:
            q["prompt"] = prompt
        return f"{m['authorization_endpoint']}?{urlencode(q)}"

    async def _token(self, form: dict[str, str]) -> dict[str, Any]:
        m = await self.meta()
        auth = (self.client_id, self.client_secret) if self.client_secret else None
        if not self.client_secret:
            form = {**form, "client_id": self.client_id}
        try:
            r = await self.http.post(m["token_endpoint"], data=form, auth=auth)
        except httpx.HTTPError as exc:
            raise DependencyUnavailable("issuer", "Sign-in is not available right now. Try again shortly.") from exc
        if r.status_code >= 500:
            raise DependencyUnavailable("issuer", "Sign-in is not available right now. Try again shortly.")
        body = r.json()
        if r.status_code != 200:
            raise IssuerError(str(body.get("error", "invalid_grant")))
        return body

    async def exchange(self, code: str, verifier: str) -> TokenSet:
        return TokenSet.from_response(await self._token(
            {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri, "code_verifier": verifier}))

    async def refresh(self, tokens: TokenSet) -> TokenSet:
        if not tokens.refresh_token:
            raise IssuerError("no_refresh_token")
        return TokenSet.from_response(
            await self._token({"grant_type": "refresh_token", "refresh_token": tokens.refresh_token}), tokens.refresh_token)

    async def _keys(self, force: bool = False) -> jwt.PyJWKSet:
        if self._jwks is None or force and time.monotonic() - self._jwks_at > 30:
            m = await self.meta()
            self._jwks = jwt.PyJWKSet.from_dict(await self._get_json(m["jwks_uri"]))
            self._jwks_at = time.monotonic()
        return self._jwks

    async def verify_id_token(self, id_token: str, nonce: str) -> dict[str, Any]:
        """AUTH-001/002: RS256 signature, iss, aud, exp, nonce. Refetch keys once on an unknown kid."""
        kid = jwt.get_unverified_header(id_token).get("kid")
        keys = await self._keys()
        if kid not in {k.key_id for k in keys.keys}:
            keys = await self._keys(force=True)
        try:
            key = next(k for k in keys.keys if k.key_id == kid) if kid else keys.keys[0]
            claims = jwt.decode(id_token, key=key, algorithms=["RS256"], audience=self.client_id,
                                issuer=(await self.meta())["issuer"], options={"require": ["exp", "iat", "sub", "aud", "iss"]},
                                leeway=60)
        except (StopIteration, jwt.PyJWTError) as exc:
            raise SuiteError("unauthenticated", "Sign-in could not be checked. Sign in again.") from exc
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise SuiteError("unauthenticated", "Sign-in could not be checked. Sign in again.")
        return claims

    async def userinfo(self, access_token: str, cache_s: int = 60) -> dict[str, Any]:
        """Validates a bearer token at the issuer (AUTH-008). Cached briefly by token hash."""
        h = hashlib.sha256(access_token.encode()).hexdigest()
        hit = self._userinfo_cache.get(h)
        if hit and time.monotonic() - hit[0] < cache_s:
            return hit[1]
        m = await self.meta()
        info = await self._get_json(m["userinfo_endpoint"], headers={"authorization": f"Bearer {access_token}"})
        if len(self._userinfo_cache) > 10_000:
            self._userinfo_cache.clear()
        self._userinfo_cache[h] = (time.monotonic(), info)
        return info

    async def end_session_url(self, id_token: str | None, post_logout_redirect_uri: str) -> str:
        m = await self.meta()
        q = {"client_id": self.client_id, "post_logout_redirect_uri": post_logout_redirect_uri}
        if id_token:
            q["id_token_hint"] = id_token
        return f"{m.get('end_session_endpoint', self.issuer.rstrip('/') + '/oauth/end-session')}?{urlencode(q)}"

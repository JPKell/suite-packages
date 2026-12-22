"""Server-side sessions (AUTH-005): the cookie holds a random id; tokens live in the app database, encrypted."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import DateTime, String, Text, delete, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import JSON
from suite_common.db import Base

from .crypto import Sealer, hash_id
from .issuer import TokenSet

IDLE = timedelta(days=7)
ABSOLUTE = timedelta(days=30)


class SessionRow(Base):
    __tablename__ = "suite_sessions"
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    sub: Mapped[str] = mapped_column(String(255), index=True)
    claims: Mapped[dict[str, Any]] = mapped_column(JSON().with_variant(JSONB, "postgresql"))
    tokens: Mapped[str] = mapped_column(Text)  # sealed TokenSet
    csrf: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


@dataclass
class Session:
    id_hash: str
    sub: str
    claims: dict[str, Any]
    tokens: TokenSet
    csrf: str
    created_at: datetime
    last_seen: datetime

    @property
    def expires_at(self) -> datetime:
        return min(self.last_seen + IDLE, self.created_at + ABSOLUTE)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=UTC)


class SessionStore:
    def __init__(self, factory: async_sessionmaker[AsyncSession], sealer: Sealer) -> None:
        self.factory = factory
        self.sealer = sealer

    def _to_session(self, row: SessionRow) -> Session | None:
        raw = self.sealer.open(row.tokens)
        if raw is None:
            return None
        return Session(row.id_hash, row.sub, row.claims, TokenSet(**raw), row.csrf, _aware(row.created_at), _aware(row.last_seen))

    async def create(self, claims: dict[str, Any], tokens: TokenSet) -> tuple[str, Session]:
        sid = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        row = SessionRow(id_hash=hash_id(sid), sub=claims["sub"], claims=claims, tokens=self.sealer.seal(tokens.__dict__),
                         csrf=secrets.token_urlsafe(32), created_at=now, last_seen=now)
        async with self.factory() as db, db.begin():
            db.add(row)
        return sid, self._to_session(row)  # type: ignore[return-value]

    async def get(self, sid: str) -> Session | None:
        async with self.factory() as db, db.begin():
            row = await db.get(SessionRow, hash_id(sid))
            if row is None:
                return None
            session = self._to_session(row)
            now = datetime.now(UTC)
            if session is None or now > session.expires_at:
                await db.delete(row)
                return None
            if now - session.last_seen > timedelta(minutes=5):  # avoid a write per request
                row.last_seen = now
                session.last_seen = now
            return session

    async def refresh_tokens(self, id_hash: str, refresh: Any) -> TokenSet | None:
        """AUTH-007: one refresh in flight per session. The row is locked (Postgres) while the issuer
        is called, so a second worker waits and then reads the new tokens instead of reusing the spent one."""
        async with self.factory() as db, db.begin():
            stmt = select(SessionRow).where(SessionRow.id_hash == id_hash)
            if db.bind.dialect.name == "postgresql":
                stmt = stmt.with_for_update()
            row = (await db.execute(stmt)).scalar_one_or_none()
            if row is None:
                return None
            current = TokenSet(**self.sealer.open(row.tokens))
            if not current.expiring():
                return current  # someone else refreshed while we waited
            new = await refresh(current)
            row.tokens = self.sealer.seal(new.__dict__)
            return new

    async def delete(self, id_hash: str) -> None:
        async with self.factory() as db, db.begin():
            await db.execute(delete(SessionRow).where(SessionRow.id_hash == id_hash))

    async def delete_for_sub(self, sub: str) -> None:
        """Used when the issuer reports the account disabled or signed out everywhere."""
        async with self.factory() as db, db.begin():
            await db.execute(delete(SessionRow).where(SessionRow.sub == sub))

    async def purge_expired(self) -> int:
        cutoff_idle = datetime.now(UTC) - IDLE
        cutoff_abs = datetime.now(UTC) - ABSOLUTE
        async with self.factory() as db, db.begin():
            r = await db.execute(delete(SessionRow).where((SessionRow.last_seen < cutoff_idle) | (SessionRow.created_at < cutoff_abs)))
            return r.rowcount or 0


def now_s() -> float:
    return time.time()

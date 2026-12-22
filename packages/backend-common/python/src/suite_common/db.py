"""DATA-001..004: async engine for the app's database on the shared Postgres, with verify-full TLS."""

from __future__ import annotations

import ssl
from collections.abc import AsyncIterator
from datetime import datetime
from uuid import UUID

try:
    from sqlalchemy import DateTime, MetaData, String, func
    from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
    from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
except ImportError as missing:  # the base package has no database driver (0.2.0)
    raise ImportError("suite_common.db needs the db extra: depend on suite-backend-common[db]") from missing

from .ids import uuid7
from .settings import SuiteSettings

NAMING = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


class IdMixin:
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid7)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class OwnedMixin:
    owner_sub: Mapped[str] = mapped_column(String(255), index=True)


def ssl_context(settings: SuiteSettings) -> ssl.SSLContext | None:
    """verify-full against the suite CA. Returns None only outside prod with no CA configured."""
    if settings.suite_ca_file is None:
        if settings.is_prod:
            raise RuntimeError("SUITE_CA_FILE is required in prod (Postgres uses verify-full TLS)")
        return None
    ctx = ssl.create_default_context(cafile=str(settings.suite_ca_file))
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def create_engine(settings: SuiteSettings, **kwargs) -> AsyncEngine:
    if settings.database_url is None:
        raise RuntimeError("DATABASE_URL_FILE is not set")
    connect_args = {"ssl": ctx} if (ctx := ssl_context(settings)) else {}
    return create_async_engine(
        settings.database_url.get_secret_value(), pool_pre_ping=True, pool_size=5, max_overflow=5,
        connect_args=connect_args, **kwargs,
    )


def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


def database_check(engine: AsyncEngine):
    from sqlalchemy import text

    from .health import Check

    async def fn() -> bool:
        async with engine.connect() as conn:
            await conn.execute(text("select 1"))
        return True

    return Check("database", fn)


async def session_dependency(factory: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    async with factory() as session:
        yield session

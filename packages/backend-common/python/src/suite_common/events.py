"""EVT-001..006: transactional outbox and NATS JetStream relay.

Write the event in the same transaction as the change:

    async with session.begin():
        note = Note(...); session.add(note)
        record_event(session, new_event(source="jot", type="note.created", subject=..., sensitivity="s2", actor_sub=sub))

The relay (one per app, started by create_app when SUITE_EVENTS_URL is set) publishes pending rows to
`suite.<source>.<object>.<verb>` with the event id as the NATS message id, so JetStream drops duplicates.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol
from uuid import UUID

try:
    from sqlalchemy import DateTime, Integer, String, Text, select, update
    from sqlalchemy.dialects.postgresql import JSONB
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
    from sqlalchemy.orm import Mapped, mapped_column
    from sqlalchemy.types import JSON
except ImportError as missing:  # the base package has no database driver (0.2.0)
    raise ImportError("suite_common.events needs the events extra: depend on suite-backend-common[events]") from missing

from .db import Base

if TYPE_CHECKING:
    from suite_schemas import EventEnvelope

log = logging.getLogger("suite.events")
STREAM = "SUITE"


class OutboxRow(Base):
    __tablename__ = "suite_outbox"
    id: Mapped[UUID] = mapped_column(primary_key=True)
    subject: Mapped[str] = mapped_column(String(200))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON().with_variant(JSONB, "postgresql"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True, default=None)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)


def subject_for(envelope: EventEnvelope) -> str:
    obj, verb = envelope.type.split(".", 1)
    return f"suite.{envelope.source}.{obj}.{verb}"


def record_event(session: AsyncSession, envelope: EventEnvelope) -> None:
    """Add the event to the outbox inside the caller's transaction (EVT-003)."""
    payload = envelope.model_dump(mode="json")
    session.add(OutboxRow(id=UUID(payload["id"]), subject=subject_for(envelope), payload=payload))


class Publisher(Protocol):
    async def publish(self, subject: str, payload: bytes, *, msg_id: str) -> None: ...


class JetStreamPublisher:
    """Thin wrapper over nats-py JetStream with TLS from the suite CA."""

    def __init__(self, url: str, creds_file: str | None, ca_file: str | None) -> None:
        self.url, self.creds_file, self.ca_file = url, creds_file, ca_file
        self._nc = None
        self._js = None

    async def connect(self) -> None:
        import ssl

        import nats

        tls = ssl.create_default_context(cafile=self.ca_file) if self.ca_file else None
        self._nc = await nats.connect(self.url, user_credentials=self.creds_file, tls=tls, name="suite-outbox")
        self._js = self._nc.jetstream()

    async def publish(self, subject: str, payload: bytes, *, msg_id: str) -> None:
        if self._js is None:
            await self.connect()
        await self._js.publish(subject, payload, stream=STREAM, headers={"Nats-Msg-Id": msg_id})

    async def close(self) -> None:
        if self._nc is not None:
            await self._nc.drain()


def events_check(factory: async_sessionmaker[AsyncSession], delayed_s: float = 300, stuck_s: float = 3600):
    """EVT-008: readiness reports events that are not leaving. Degraded when the oldest unsent event
    is older than `delayed_s`, down after `stuck_s`. (Jot's events failed for hours while
    readiness said "ok".) Add it whenever the app runs the relay."""
    from sqlalchemy import func

    from .health import Check, CheckResult

    async def fn() -> CheckResult:
        async with factory() as session:
            oldest = await session.scalar(select(func.min(OutboxRow.created_at)).where(OutboxRow.published_at.is_(None)))
        if oldest is None:
            return CheckResult("ok")
        if oldest.tzinfo is None:
            oldest = oldest.replace(tzinfo=UTC)
        age = (datetime.now(UTC) - oldest).total_seconds()
        if age > stuck_s:
            return CheckResult("down", "events_stuck")
        if age > delayed_s:
            return CheckResult("degraded", "events_delayed")
        return CheckResult("ok")

    return Check("events", fn, timeout_s=1.0)


async def relay_once(factory: async_sessionmaker[AsyncSession], publisher: Publisher, batch: int = 100) -> int:
    """Publish up to `batch` pending rows in order. Returns how many were published."""
    sent = 0
    async with factory() as session, session.begin():
        stmt = select(OutboxRow).where(OutboxRow.published_at.is_(None)).order_by(OutboxRow.created_at).limit(batch)
        if session.bind.dialect.name == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)
        rows = (await session.execute(stmt)).scalars().all()
        for row in rows:
            try:
                await publisher.publish(row.subject, json.dumps(row.payload).encode(), msg_id=str(row.id))
            except Exception as exc:  # noqa: BLE001 - leave for the next pass; keep order by stopping here
                await session.execute(
                    update(OutboxRow)
                    .where(OutboxRow.id == row.id)
                    .values(attempts=row.attempts + 1, last_error=type(exc).__name__)
                )
                log.warning("event publish failed", extra={"event": "events.publish_failed", "data": {"subject": row.subject}})
                break
            row.published_at = datetime.now(UTC)
            sent += 1
    return sent


async def relay_forever(factory: async_sessionmaker[AsyncSession], publisher: Publisher, interval_s: float = 1.0) -> None:
    while True:
        try:
            while await relay_once(factory, publisher):
                pass
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("outbox relay error", extra={"event": "events.relay_error"})
        await asyncio.sleep(interval_s)


class ProcessedEvent(Base):
    """Consumers record handled event ids here, in the same transaction as their effect (EVT-005)."""

    __tablename__ = "suite_processed_events"
    consumer: Mapped[str] = mapped_column(String(100), primary_key=True)
    event_id: Mapped[UUID] = mapped_column(primary_key=True)
    processed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))


async def already_processed(session: AsyncSession, consumer: str, event_id: UUID) -> bool:
    """Call inside the handler's transaction; returns True if this consumer has seen the event."""
    if await session.get(ProcessedEvent, (consumer, event_id)) is not None:
        return True
    session.add(ProcessedEvent(consumer=consumer, event_id=event_id))
    return False

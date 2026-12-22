import uuid

from sqlalchemy.ext.asyncio import create_async_engine
from suite_schemas import new_event

from suite_common.db import Base, session_factory
from suite_common.events import OutboxRow, already_processed, events_check, record_event, relay_once
from suite_common.prompts import load


class FakePublisher:
    def __init__(self, fail_after=None):
        self.sent, self.fail_after = [], fail_after

    async def publish(self, subject, payload, *, msg_id):
        if self.fail_after is not None and len(self.sent) >= self.fail_after:
            raise ConnectionError("nats down")
        self.sent.append((subject, msg_id))


async def setup():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return session_factory(engine)


def ev(i):
    return new_event(
        source="jot",
        type="note.created",
        subject={"type": "note", "id": str(uuid.uuid4()), "version": i},
        sensitivity="s2",
        actor_sub="u_1",
    )


async def test_outbox_relay_publishes_in_order_and_once():
    factory = await setup()
    async with factory() as s, s.begin():
        for i in range(1, 4):
            record_event(s, ev(i))
    pub = FakePublisher(fail_after=2)
    assert await relay_once(factory, pub) == 2
    assert all(sub == "suite.jot.note.created" for sub, _ in pub.sent)
    pub.fail_after = None
    assert await relay_once(factory, pub) == 1
    assert await relay_once(factory, pub) == 0
    async with factory() as s:
        rows = (await s.execute(OutboxRow.__table__.select())).all()
        assert all(r.published_at is not None for r in rows)


async def test_consumer_idempotency():
    factory = await setup()
    eid = uuid.uuid4()
    async with factory() as s, s.begin():
        assert await already_processed(s, "map.topics", eid) is False
    async with factory() as s, s.begin():
        assert await already_processed(s, "map.topics", eid) is True


def test_prompt_loader(tmp_path):
    (tmp_path / "summary.md").write_text("---\nid: summary\nversion: 3\ndescription: Summarise a note\n---\nSummarise:\n{note}\n")
    p = load("summary", tmp_path)
    assert p.render(note="hi").endswith("hi") and p.record == {"prompt_id": "summary", "prompt_version": "3"}


def test_nats_can_sign_in_with_a_creds_file():
    # Jot's events never left (ModuleNotFoundError: nkeys) until this was a dependency.
    import nkeys  # noqa: F401


async def test_events_check_reports_events_that_do_not_leave():
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    factory = await setup()
    check = events_check(factory)
    assert (await check.fn()).status == "ok"  # nothing waiting
    async with factory() as s, s.begin():
        record_event(s, ev(1))
    assert (await check.fn()).status == "ok"  # just written
    for minutes, status, detail in ((10, "degraded", "events_delayed"), (90, "down", "events_stuck")):
        async with factory() as s, s.begin():
            await s.execute(update(OutboxRow).values(created_at=datetime.now(UTC) - timedelta(minutes=minutes)))
        r = await check.fn()
        assert (r.status, r.detail) == (status, detail)
    assert await relay_once(factory, FakePublisher()) == 1
    assert (await check.fn()).status == "ok"  # sent: fine again

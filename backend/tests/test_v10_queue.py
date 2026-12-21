"""V10 queue reliability on SQLite: dead letters, backoff, backpressure,
lease recovery and diagnostics. Concurrency is tested on PostgreSQL in
test_v10_queue_pg.py."""

# ruff: noqa: F811
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

from tests.test_access import client, login, m  # noqa: F401

LINES = "\n".join(
    f"2026-12-17T12:00:{i:02d}Z srv sshd: Failed password for ada from 192.0.2.44 port 22"
    for i in range(12)
)


def enqueue(cl, body=LINES):
    r = cl.post("/api/ingest?kind=linux", content=body)
    assert r.status_code == 202, r.text
    return r.json()["id"]


def state(bid):
    from app.schema_v10 import batches

    with m.db.connect() as c:
        return c.execute(sa.select(batches).where(batches.c.id == bid)).first()


def test_failures_back_off_then_dead_letter_with_reason(client, monkeypatch):
    from app import engine, worker
    from app.schema_v10 import batches

    login(client)
    bid = enqueue(client)

    def boom(*a, **k):
        raise RuntimeError("secret event data 192.0.2.44")

    original = engine.run
    monkeypatch.setattr(engine, "run", boom)
    for attempt in (1, 2, 3):
        assert worker.process(m.db)
        row = state(bid)
        assert row.attempts == attempt and row.lease_owner is None
        assert "RuntimeError" in row.last_error and "192.0.2" not in row.last_error
        if attempt < 3:
            assert row.state == "queued"
            # Exponential back-off: not due again immediately.
            assert not worker.process(m.db)
            with m.db.begin() as c:
                c.execute(
                    batches.update()
                    .where(batches.c.id == bid)
                    .values(due=datetime.now(timezone.utc))
                )
    assert state(bid).state == "failed"
    # No partial events were committed by failed attempts.
    with m.db.connect() as c:
        assert c.exec_driver_sql("SELECT count(*) FROM events").scalar() == 0
    q = client.get("/api/queue").json()
    assert q["counts"]["failed"] == 1 and q["dead_letter"][0]["id"] == bid
    # Manual retry from the dead-letter state succeeds once the cause is fixed.
    monkeypatch.setattr(engine, "run", original)
    assert client.post(f"/api/batches/{bid}/retry").status_code == 200
    while worker.process(m.db):
        pass
    assert state(bid).state == "done"


def test_expired_lease_is_recovered_without_duplicates(client):
    from app import worker
    from app.schema_v10 import batches

    login(client)
    bid = enqueue(client)
    # Worker "w1" claims and dies before committing anything.
    job, org, attempts = worker.claim(m.db, "w1")
    assert job.id == bid and state(bid).state == "processing"
    assert worker.recover(m.db) == 0  # lease still valid
    q = client.get("/api/queue").json()
    assert q["processing"][0]["lease_owner"] == "w1"
    with m.db.begin() as c:
        c.execute(
            batches.update().values(
                lease_until=datetime.now(timezone.utc) - timedelta(seconds=1)
            )
        )
    assert worker.recover(m.db) == 1
    assert state(bid).state == "queued"
    assert worker.process(m.db, "w2") and state(bid).state == "done"
    # The dead worker comes back: its lease is gone, its work is rolled back.
    with m.db.connect() as c:
        events = c.exec_driver_sql("SELECT count(*) FROM events").scalar()
        alerts = c.exec_driver_sql("SELECT count(*) FROM alerts").scalar()
    assert worker._process_safely(m.db, job, org, attempts, "w1") is True
    with m.db.connect() as c:
        assert c.exec_driver_sql("SELECT count(*) FROM events").scalar() == events
        assert c.exec_driver_sql("SELECT count(*) FROM alerts").scalar() == alerts
    assert events == 12 and alerts >= 1 and state(bid).state == "done"


def test_dead_letter_after_repeated_lease_expiry(client, monkeypatch):
    from app import worker
    from app.schema_v10 import batches

    login(client)
    bid = enqueue(client)
    for _ in range(worker.MAX_ATTEMPTS):
        worker.claim(m.db, "crashy")
        with m.db.begin() as c:
            c.execute(
                batches.update().values(
                    lease_until=datetime.now(timezone.utc) - timedelta(seconds=1)
                )
            )
        worker.recover(m.db)
    row = state(bid)
    assert row.state == "failed" and "kira" in row.last_error


def test_backpressure_rejects_when_backlog_is_full(client, monkeypatch):
    from app import logs

    login(client)
    monkeypatch.setattr(logs, "QUEUE_LIMIT", 2)
    enqueue(client)
    enqueue(client)
    r = client.post("/api/ingest?kind=linux", content=LINES)
    assert r.status_code == 503 and r.headers["retry-after"] == "30"
    assert client.get("/api/queue").json()["counts"]["queued"] == 2


def test_queue_view_is_admin_only(client):
    login(client)
    client.post("/api/users", json=dict(name="viv", password=m_pw(), role="Viewer"))
    from fastapi.testclient import TestClient

    from tests.test_access import headers

    v = TestClient(m.app, headers=headers)
    login(v, "viv", m_pw())
    assert v.get("/api/queue").status_code == 403


def m_pw():
    from tests.test_access import pw

    return pw

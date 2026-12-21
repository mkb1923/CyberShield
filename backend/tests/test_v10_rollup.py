"""V10 rollups: identical figures to raw queries, late events, retries,
retention rebuild, stale fallback."""

# ruff: noqa: F811
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

from tests.test_access import client, login, m  # noqa: F401


def lines(when, n, ip="192.0.2.50", account="ada", ok=False):
    word = "Accepted" if ok else "Failed"
    return "\n".join(
        f"{(when + timedelta(seconds=i * 7)):%Y-%m-%dT%H:%M:%SZ} web1 sshd: {word} password "
        f"for {account} from {ip} port 22"
        for i in range(n)
    )


def send(cl, body):
    from app.worker import process

    assert cl.post("/api/ingest?kind=linux", content=body).status_code == 202
    while process(m.db):
        pass


def check(cl):
    for rng in ("24h", "7d", "30d"):
        r = cl.get(f"/api/rollups?range={rng}").json()
        assert r["fresh"], r
        assert r["check"]["equal"], (rng, r["check"])


def test_rollup_matches_raw_including_late_events(client):
    login(client)
    now = datetime.now(timezone.utc)
    send(client, lines(now - timedelta(hours=3, minutes=10), 30))
    send(client, lines(now - timedelta(minutes=20), 12, ip="198.51.100.4", ok=True))
    # Late arrival: an event from two days ago, ingested now.
    send(
        client,
        lines(now - timedelta(days=2, hours=1), 5, ip="203.0.113.7", account="bob"),
    )
    # Linux "message repeated" lines count as several attempts.
    repeated = (
        f"{now - timedelta(hours=1):%b %d %H:%M:%S} web1 sshd[1]: message repeated 4 times: "
        "[ Failed password for ada from 192.0.2.50 port 22 ssh2]"
    )
    send(client, repeated)
    check(client)
    ov = client.get("/api/soc/overview?range=7d").json()
    assert ov["aggregation"]["source"] == "rollup" and ov["aggregation"]["fresh"]
    assert ov["counters"]["events"] == 48
    accounts = {x["name"]: x["count"] for x in ov["targets"]["accounts"]}
    assert accounts["bob"] == 5 and accounts["ada"] >= 31


def test_stale_rollups_fall_back_to_raw_and_rebuild(client):
    from app.schema_v3 import e

    login(client)
    now = datetime.now(timezone.utc)
    send(client, lines(now - timedelta(hours=2), 10))
    before = client.get("/api/soc/overview?range=24h").json()
    # Remove events outside the worker (like retention): rollups are stale.
    with m.db.begin() as c:
        c.execute(e.delete().where(e.c.raw_id.in_(sa.select(e.c.raw_id).limit(4))))
    ov = client.get("/api/soc/overview?range=24h").json()
    assert ov["aggregation"] == {**ov["aggregation"], "source": "raw", "fresh": False}
    assert ov["counters"]["events"] == before["counters"]["events"] - 4
    assert client.post("/api/rollups/rebuild").json()["events"] == 6
    check(client)
    assert (
        client.get("/api/soc/overview?range=24h").json()["aggregation"]["source"]
        == "rollup"
    )


def test_failed_attempts_do_not_count_twice(client, monkeypatch):
    from app import engine, worker
    from app.schema_v10 import batches

    login(client)
    original = engine.run
    monkeypatch.setattr(
        engine, "run", lambda *a, **k: (_ for _ in ()).throw(RuntimeError())
    )
    assert (
        client.post(
            "/api/ingest?kind=linux",
            content=lines(datetime.now(timezone.utc) - timedelta(hours=1), 6),
        ).status_code
        == 202
    )
    worker.process(m.db)
    monkeypatch.setattr(engine, "run", original)
    with m.db.begin() as c:
        c.execute(batches.update().values(due=datetime.now(timezone.utc)))
    while worker.process(m.db):
        pass
    check(client)
    assert client.get("/api/rollups").json()["counted"] == 6


def test_rollup_admin_only(client):
    from fastapi.testclient import TestClient

    from tests.test_access import headers, pw

    login(client)
    client.post("/api/users", json=dict(name="ana", password=pw, role="Analyst"))
    a = TestClient(m.app, headers=headers)
    login(a, "ana")
    assert a.get("/api/rollups").status_code == 403
    assert a.post("/api/rollups/rebuild").status_code == 403


def test_boundary_prefix_and_suffix(client):
    from app import rollup
    from app.tenancy import scope

    login(client)
    start = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
    send(client, lines(start, 10, account="old"))
    send(client, lines(start + timedelta(minutes=11), 4, ip="198.51.100.9"))
    send(client, lines(start + timedelta(minutes=32), 7, account="later"))
    send(client, lines(start + timedelta(hours=2), 8, ok=True))
    with scope(1), m.db.connect() as c:
        for minute in (0, 1, 10, 11, 12, 29, 30, 32, 45, 59):
            since = start + timedelta(minutes=minute)
            assert rollup.compare(c, since, start + timedelta(days=1), "hour")["equal"]

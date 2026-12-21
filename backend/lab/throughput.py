"""Comparable worker throughput: 30 batches x 100 Linux sshd events (3,000).

Same workload as lab/queue_pg.py scaled up so a run lasts several seconds.
Every correlation enabled, PostgreSQL with RLS, an empty disposable Redis.

    CS_REDIS_URL=redis://127.0.0.1:16382/13 python -m pytest -q -s lab/throughput.py
"""

import json
from collections import Counter
import os
from time import perf_counter

import redis
from fastapi.testclient import TestClient

from tests.test_access import headers, login, m, pw
from tests.test_tenancy_pg import pg  # noqa: F401
from tests.test_v10_correlation import enable
from app.tenancy import scope
from app.worker import process


def test_throughput(pg, monkeypatch):  # noqa: F811
    cache = redis.Redis.from_url(os.environ["CS_REDIS_URL"])
    assert cache.ping() and not cache.dbsize()
    db, _ = pg
    monkeypatch.setattr(m, "cache", cache)
    monkeypatch.setattr(m, "db", db)
    with scope(1), db.begin() as c:
        m.add_user(c, m.Create(name="root", password=pw, role="Admin"), org=1)
    cl = TestClient(m.app, headers=headers)
    assert login(cl).is_success
    enable(cl)
    if os.environ.get("CS_BENCH_CONTEXT") == "0":
        # Same alert volume as releases without contextual scoring.
        config = cl.get("/api/rules").json()["config"]
        assert cl.put("/api/rules", json=dict(config, context_scoring=0)).is_success
    for i in range(1, 31):
        lines = [
            f"2026-12-{i % 28 + 1:02}T10:{j // 60:02}:{j % 60:02}Z srv{i} sshd: "
            f"{'Failed' if j < 12 else 'Accepted'} password for u{i} from 192.0.2.{i} port 22"
            for j in range(100)
        ]
        res = cl.post("/api/ingest?kind=linux", content="\n".join(lines))
        assert res.status_code == 202
    t = perf_counter()
    n = 0
    while process(db):
        n += 1
    elapsed = perf_counter() - t
    assert n == 30
    alerts = (
        cl.get("/api/alerts?size=100").json()
        + cl.get(
            "/api/alerts?size=100&before="
            + str(min(a["id"] for a in cl.get("/api/alerts?size=100").json()))
        ).json()
    )
    print(
        json.dumps(
            dict(
                events=3000,
                worker_s=round(elapsed, 3),
                worker_eps=round(3000 / elapsed, 1),
                alerts=len(alerts),
                rules=dict(sorted(Counter(a["rule"] for a in alerts).items())),
            )
        )
    )

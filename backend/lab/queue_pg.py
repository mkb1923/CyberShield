"""Use isolated PostgreSQL and an empty disposable loopback Redis only."""

import json
import os
from statistics import median
from time import perf_counter
import redis
from fastapi.testclient import TestClient
from tests.test_access import headers, login, m, pw
from tests.test_tenancy_pg import pg  # noqa: F401
from tests.test_v10_correlation import enable
from tests.test_v9 import window
from app.tenancy import scope
from app.worker import process
from app import correlation


def test_queue(pg, monkeypatch):  # noqa: F811
    assert os.environ["CS_REDIS_URL"] == "redis://127.0.0.1:16382/13"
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
    measured = []
    orig = correlation.run

    def timed(*args):
        t = perf_counter()
        out = orig(*args)
        measured.append(perf_counter() - t)
        return out

    monkeypatch.setattr(correlation, "run", timed)
    api = []
    workers = []
    hunt = []
    for i in range(1, 11):
        lines = [
            f"2026-12-{i:02}T10:{j // 60:02}:{j % 60:02}Z srv{i} sshd: {'Failed' if j < 12 else 'Accepted'} password for u{i} from 192.0.2.{i} port 22"
            for j in range(100)
        ]
        t = perf_counter()
        res = cl.post("/api/ingest?kind=linux", content="\n".join(lines))
        api.append(perf_counter() - t)
        assert res.status_code == 202
    assert cl.get("/api/queue").json()["counts"]["queued"] == 10
    for i in range(10):
        t = perf_counter()
        assert process(db)
        workers.append(perf_counter() - t)
    counts = cl.get("/api/queue").json()["counts"]
    assert counts == dict(done=10, queued=0, processing=0, failed=0)
    assert len(measured) == 10
    for i in range(10):
        t = perf_counter()
        res = cl.post("/api/hunt/search", json=window())
        hunt.append(perf_counter() - t)
        assert res.json()["total"] == 1000
    hits = [
        a
        for a in cl.get("/api/alerts?rule=corr_multi_stage_auth&size=100").json()
        if a["rule"] == "corr_multi_stage_auth"
    ]
    assert len(hits) == 10
    print(
        json.dumps(
            dict(
                events=1000,
                redis=cache.info("server")["redis_version"],
                counts=counts,
                chains=len(hits),
                median_ingest_api_ms=1000 * median(api),
                median_worker_ms=1000 * median(workers),
                median_hunt_ms=1000 * median(hunt),
                worker_eps=1000 / sum(workers),
                correlation_eps=1000 / sum(measured),
            )
        )
    )

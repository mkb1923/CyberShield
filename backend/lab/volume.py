"""Isolated queue workload, 40 batches, one seeded signal per batch."""

import os
import json
import resource
from time import perf_counter
import redis
from fastapi.testclient import TestClient
from tests.test_access import headers, login, m, pw
from tests.test_tenancy_pg import pg  # noqa: F401
from tests.test_v10_correlation import enable
from tests.test_v9 import window
from app.tenancy import scope
from app.worker import process


def percentiles(times):
    return [
        round(sorted(times)[round(q * (len(times) - 1))] * 1000, 2)
        for q in (0.5, 0.95, 0.99)
    ]


def test_volume(pg, monkeypatch):  # noqa: F811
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
    enable(cl, enabled=["auth_pressure"])

    def size():
        with db.connect() as c:
            return c.exec_driver_sql(
                "SELECT pg_database_size(current_database())"
            ).scalar()

    initial = size()
    api, work, total, lag = [], [], [], []
    for j in range(1, 41):
        rows = [
            dict(
                timestamp=f"2026-12-10T10:{i // 60:02}:{i % 60:02}Z",
                action="login" if i < 14 else "inventory",
                outcome="failure" if i < 14 else "unknown",
                account=f"u{j}",
                host=f"h{j}",
                src_ip=f"192.0.2.{j}",
            )
            for i in range(2500)
        ]
        for i in range(14):
            rows[i]["timestamp"] = f"2026-12-10T09:{i:02}:00Z"
        body = "\n".join(json.dumps(x) for x in rows)
        t = perf_counter()
        assert cl.post("/api/ingest?kind=json", content=body).status_code == 202
        api.append(perf_counter() - t)
        start = perf_counter()
        assert process(db)
        work.append(perf_counter() - start)
        total.append(perf_counter() - t)
        with scope(1), db.connect() as c:
            lag.append(
                c.exec_driver_sql(
                    "SELECT extract(epoch from (started-received)) FROM ingestion_batches ORDER BY received DESC LIMIT 1"
                ).scalar()
            )
        if j in (4, 20, 40):
            counts = cl.get("/api/queue").json()["counts"]
            assert counts["done"] == j and not counts["failed"]
            found = cl.get("/api/alerts?rule=auth_pressure&size=100").json()
            assert len(found) == j and len({x["group_key"] for x in found}) == j
            assert (
                cl.post("/api/hunt/search", json=window()).json()["total"] == j * 2500
            )
            print(
                "VOLUME",
                json.dumps(
                    dict(
                        events=j * 2500,
                        hits=len(found),
                        api_ms=percentiles(api),
                        work_ms=percentiles(work),
                        total_ms=percentiles(total),
                        lag_ms=percentiles([float(v) for v in lag]),
                        eps=round(j * 2500 / sum(total), 1),
                        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                        growth=size() - initial,
                    )
                ),
                flush=True,
            )

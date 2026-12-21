"""Multi-worker processing against real PostgreSQL: concurrent workers,
crash recovery, and equality with sequential processing (no duplicate
events, alerts or incidents)."""

# ruff: noqa: F811
import threading
from datetime import datetime, timedelta, timezone

import fakeredis
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from tests.test_access import headers, m, pw
from tests.test_tenancy_pg import PG, pg  # noqa: F401

pytestmark = pytest.mark.skipif(not PG, reason="CS_PG_URL not set")


def batch(n, offset):
    return "\n".join(
        f"2026-12-17T12:{offset:02d}:{i:02d}Z srv sshd: Failed password for "
        f"{'ada' if i % 2 else 'bea'} from 192.0.2.77 port 22"
        for i in range(n)
    )


@pytest.fixture(scope="module")
def env(pg):
    from app.tenancy import scope

    engine, url = pg
    saved = m.db, m.cache
    m.db, m.cache = engine, fakeredis.FakeRedis()
    with scope(1), engine.begin() as c:
        m.add_user(c, m.Create(name="qadmin", password=pw, role="Admin"), org=1)
    owner = sa.create_engine(url)
    with owner.begin() as c:
        c.exec_driver_sql("UPDATE users SET platform_admin = true")
    cl = TestClient(m.app, headers=headers)
    assert cl.post("/api/login", json=dict(name="qadmin", password=pw)).is_success
    orgs = [1]
    for name in ("Paralel B", "Paralel C"):
        orgs.append(cl.post("/api/orgs", json=dict(name=name)).json()["id"])
    yield dict(cl=cl, engine=engine, owner=owner, orgs=orgs)
    owner.dispose()
    m.db, m.cache = saved


def fill(env, org, batches=10, n=8):
    cl = env["cl"]
    assert cl.post("/api/orgs/switch", json=dict(org=org)).is_success
    for k in range(batches):
        r = cl.post("/api/ingest?kind=linux", content=batch(n, k))
        assert r.status_code == 202


def summary(env, org):
    with env["owner"].connect() as c:
        q = lambda sql: c.exec_driver_sql(sql, (org,)).all()  # noqa: E731
        return dict(
            events=q("SELECT count(*) FROM events WHERE org_id = %s")[0][0],
            alerts=sorted(
                map(
                    tuple,
                    q(
                        "SELECT rule, dimension, group_key, count(*) FROM alerts "
                        "WHERE org_id = %s GROUP BY 1, 2, 3"
                    ),
                )
            ),
            incidents=q("SELECT count(*) FROM incidents WHERE org_id = %s")[0][0],
            attempts=q(
                "SELECT state, max(attempts) FROM ingestion_batches "
                "WHERE org_id = %s GROUP BY 1"
            ),
        )


def drain(engine, workers):
    from app import worker

    def loop(name):
        idle = 0
        while idle < 3:
            idle = 0 if worker.process(engine, name) else idle + 1

    threads = [threading.Thread(target=loop, args=(f"w{i}",)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert not any(t.is_alive() for t in threads)


def test_concurrent_workers_match_sequential_processing(env):
    from app import worker

    ref, par = env["orgs"][1], env["orgs"][2]
    fill(env, ref)
    with env["engine"].connect():
        pass
    while worker.process(env["engine"], "solo"):
        pass
    fill(env, par)
    fill(env, 1, batches=6)
    drain(env["engine"], workers=4)
    a, b = summary(env, ref), summary(env, par)
    assert a["events"] == b["events"] == 80
    assert a["alerts"] and a["alerts"] == b["alerts"]
    assert all(n == 1 for *_, n in b["alerts"])  # one alert per key
    assert a["incidents"] == b["incidents"]
    assert b["attempts"] == [("done", 1)]
    assert summary(env, 1)["events"] == 48


def test_worker_crash_mid_batch_is_recovered_without_duplicates(env, monkeypatch):
    from app import engine as detection_engine, worker
    from app.schema_v10 import batches
    from app.tenancy import SYSTEM, scope

    org = env["orgs"][1]
    before = summary(env, org)
    env["cl"].post("/api/orgs/switch", json=dict(org=org))
    env["cl"].post("/api/ingest?kind=linux", content=batch(8, 40))
    original = detection_engine.run

    def crash(*a, **k):
        raise KeyboardInterrupt  # not an Exception: like a killed process

    monkeypatch.setattr(detection_engine, "run", crash)
    with pytest.raises(KeyboardInterrupt):
        worker.process(env["engine"], "doomed")
    monkeypatch.setattr(detection_engine, "run", original)
    with scope(SYSTEM), env["engine"].begin() as c:
        row = c.execute(sa.select(batches).where(batches.c.state == "processing")).one()
        assert row.lease_owner == "doomed"
        c.execute(
            batches.update()
            .where(batches.c.id == row.id)
            .values(lease_until=datetime.now(timezone.utc) - timedelta(seconds=1))
        )
    assert worker.recover(env["engine"]) == 1
    drain(env["engine"], workers=2)
    after = summary(env, org)
    assert after["events"] == before["events"] + 8
    assert all(n == 1 for *_, n in after["alerts"])
    assert after["incidents"] >= before["incidents"]
    with env["owner"].connect() as c:
        attempts = c.exec_driver_sql(
            "SELECT attempts, state FROM ingestion_batches WHERE id = %s", (row.id,)
        ).one()
    assert tuple(attempts) == (2, "done")


def test_rollups_after_concurrent_processing_match_raw(env):
    cl = env["cl"]
    for org in env["orgs"]:
        assert cl.post("/api/orgs/switch", json=dict(org=org)).is_success
        for rng in ("24h", "7d", "30d"):
            r = cl.get(f"/api/rollups?range={rng}").json()
            assert r["fresh"] and r["check"]["equal"], (org, rng, r)
        ov = cl.get("/api/soc/overview?range=7d").json()
        assert ov["aggregation"]["source"] == "rollup"
        assert ov["counters"]["events"] == r["events"]


def test_correlations_run_on_postgres(env):
    cl = env["cl"]
    org = env["orgs"][1]
    assert cl.post("/api/orgs/switch", json=dict(org=org)).is_success
    cfg = cl.get("/api/correlations/config").json()
    assert cl.put(
        "/api/correlations/config", json=dict(cfg["defaults"], accounts_threshold=2)
    ).is_success
    lines = [
        f"2026-12-18T09:00:{i:02d}Z srv sshd: Failed password for u{i % 3} from 192.0.2.99 port 22"
        for i in range(12)
    ] + [
        "2026-12-18T09:01:00Z srv sshd: Accepted password for u1 from 192.0.2.99 port 22"
    ]
    assert (
        cl.post("/api/ingest?kind=linux", content="\n".join(lines)).status_code == 202
    )
    drain(env["engine"], workers=2)
    rules = {(a["rule"], a["group_key"]) for a in cl.get("/api/alerts").json()}
    assert ("corr_multi_account_source", "192.0.2.99") in rules
    assert any(r == "corr_multi_stage_auth" for r, _ in rules)
    # Other organizations never see these correlation alerts.
    assert cl.post("/api/orgs/switch", json=dict(org=env["orgs"][2])).is_success
    assert not [
        a for a in cl.get("/api/alerts").json() if a["group_key"] == "192.0.2.99"
    ]


def test_metrics_on_postgres_scope_to_org_or_platform(env, monkeypatch):
    """A session scrape sees its own organization; the scrape token sees the
    platform total. Both run as the RLS-restricted application role."""
    import re

    cl = env["cl"]
    a, b = env["orgs"][1], env["orgs"][2]
    fill(env, a, batches=2)
    fill(env, b, batches=3)

    def queued(text):
        return float(
            re.search(
                r'^cybershield_queue_batches\{state="queued"\} (\S+)$', text, re.M
            )[1]
        )

    assert cl.post("/api/orgs/switch", json=dict(org=a)).is_success
    assert queued(cl.get("/api/metrics").text) == 2
    secret = "s" * 48
    monkeypatch.setenv("CS_METRICS_TOKEN", secret)
    anon = TestClient(m.app, headers=headers)
    text = anon.get("/api/metrics", headers={"authorization": "Bearer " + secret}).text
    assert queued(text) >= 5 and "cybershield_metrics_query_ok 1" in text


def test_scheduled_audit_verification_and_evidence_immutability(env):
    from app.governance import files, scheduled_verification, verifications
    from app.tenancy import org_ids, scope

    engine, cl = env["engine"], env["cl"]
    a = env["orgs"][1]
    assert cl.post("/api/orgs/switch", json=dict(org=a)).is_success
    first = scheduled_verification(engine, org_ids, scope)
    assert first >= 3
    assert scheduled_verification(engine, org_ids, scope) == 0  # once a day
    with scope(a), engine.connect() as c:
        mine = c.execute(sa.select(verifications)).all()
    assert len(mine) == 1 and mine[0].org_id == a and mine[0].intact
    assert mine[0].trigger == "scheduled"
    history = cl.get("/api/audit/verifications").json()
    assert len(history["items"]) == 1 and history["warnings"] == []
    manual = cl.post("/api/audit/verifications").json()
    assert (
        manual["intact"]
        and len(cl.get("/api/audit/verifications").json()["items"]) == 2
    )
    # Evidence content and hash cannot be rewritten by the application role.
    fill(env, a, batches=1, n=12)
    drain(engine, 1)
    iid = cl.get("/api/incidents").json()["items"][0]["id"]
    fid = cl.post(
        f"/api/incidents/{iid}/evidence/files?name=a.log", content=b"abc"
    ).json()["id"]
    with pytest.raises(sa.exc.ProgrammingError):
        with scope(a), engine.begin() as c:
            c.execute(
                files.update()
                .where(files.c.id == fid)
                .values(content=b"x", sha256="0" * 64)
            )
    assert cl.get(f"/api/evidence/{fid}").content == b"abc"


def test_partial_hour_ip_overlap_and_recent_feed(env):
    from app import rollup
    from app.tenancy import scope
    from app.worker import process

    cl, engine = env["cl"], env["engine"]
    assert cl.post("/api/orgs/switch", json=dict(org=1)).is_success
    first = datetime(2026, 12, 18, 10, 30, tzinfo=timezone.utc)
    lines = [
        f"{first + timedelta(minutes=i):%Y-%m-%dT%H:%M:%SZ} srv sshd: "
        "Accepted password for mix from 203.0.113.89 port 22"
        for i in range(40)
    ]
    assert (
        cl.post("/api/ingest?kind=linux", content="\n".join(lines)).status_code == 202
    )
    while process(engine):
        pass
    with scope(1), engine.connect() as c:
        for minutes in (-10, 0, 5, 31, 37):
            since = first + timedelta(minutes=minutes)
            check = rollup.compare(c, since, since + timedelta(days=1), "hour")
            assert check["equal"], check
        ids = (
            c.exec_driver_sql("SELECT raw_id FROM events ORDER BY raw_id DESC LIMIT 25")
            .scalars()
            .all()
        )
    data = cl.get("/api/soc/overview?range=24h").json()
    assert [row["raw_id"] for row in data["feed"]] == ids


def test_rollup_invalidation_is_transactional_and_scoped(env):
    from app import rollup
    from app.tenancy import scope, use

    for org in env["orgs"][:2]:
        fill(env, org, batches=1)
    drain(env["engine"], 2)
    with scope(1), env["owner"].connect() as c:
        use(c, 1)
        before = c.exec_driver_sql(
            "SELECT org_id, raw_events FROM rollup_state ORDER BY org_id"
        ).all()
        assert len(before) >= 2 and all(n for _, n in before)
        with c.begin_nested() as save:
            # A same-count mutation must force raw figures until rebuild.
            c.exec_driver_sql(
                "UPDATE events SET account='changed' WHERE raw_id = "
                "(SELECT min(raw_id) FROM events WHERE org_id=1)"
            )
            after = c.exec_driver_sql(
                "SELECT org_id, raw_events FROM rollup_state ORDER BY org_id"
            ).all()
            assert after[0] == (1, None) and after[1:] == before[1:]
            rollup.rebuild(c, 1)
            assert (
                c.exec_driver_sql(
                    "SELECT raw_events FROM rollup_state WHERE org_id=1"
                ).scalar()
                == before[0][1]
            )
            c.exec_driver_sql(
                "DELETE FROM events WHERE raw_id = "
                "(SELECT min(raw_id) FROM events WHERE org_id=1)"
            )
            assert (
                c.exec_driver_sql(
                    "SELECT raw_events FROM rollup_state WHERE org_id=1"
                ).scalar()
                is None
            )
            save.rollback()
        assert (
            c.exec_driver_sql(
                "SELECT org_id, raw_events FROM rollup_state ORDER BY org_id"
            ).all()
            == before
        )

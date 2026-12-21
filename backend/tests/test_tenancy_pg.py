"""Tenant isolation against real PostgreSQL row level security.

Runs only when CS_PG_URL points at a PostgreSQL cluster as a superuser, e.g.
``postgresql+psycopg://postgres:secret@127.0.0.1/postgres``. A throw-away
database is created, migrated with Alembic 001→009 and dropped afterwards.
The application connects through ``SET ROLE shield`` so row level security
applies exactly as in production.
"""

# ruff: noqa: F811
import os
import secrets
from pathlib import Path

import fakeredis
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from sqlalchemy import event

from tests.test_access import headers, m, pw

PG = os.getenv("CS_PG_URL")
pytestmark = pytest.mark.skipif(not PG, reason="CS_PG_URL not set")
ROOT = Path(__file__).resolve().parents[1]


def line(n, ip, account="ada", clock="12:00:0"):
    return "\n".join(
        f"2026-12-17T{clock}{i % 10}Z srv sshd: Failed password for {account} from {ip} port 22"
        for i in range(n)
    )


@pytest.fixture(scope="module")
def pg():
    from alembic import command
    from alembic.config import Config

    name = "cs_tenancy_" + secrets.token_hex(4)
    admin = sa.create_engine(PG, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.exec_driver_sql(f'CREATE DATABASE "{name}"')
        if not c.exec_driver_sql(
            "SELECT 1 FROM pg_roles WHERE rolname='shield'"
        ).scalar():
            c.exec_driver_sql("CREATE ROLE shield NOLOGIN")
    url = sa.make_url(PG).set(database=name)
    old = os.environ.get("TEST_DB")
    os.environ["TEST_DB"] = url.render_as_string(hide_password=False)
    cwd = os.getcwd()
    try:
        os.chdir(ROOT)
        command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
    finally:
        os.chdir(cwd)
        os.environ["TEST_DB"] = old or "sqlite://"
    engine = sa.create_engine(url)

    @event.listens_for(engine, "connect")
    def _role(dbapi, _):
        with dbapi.cursor() as cur:
            cur.execute("SET ROLE shield")
        dbapi.commit()

    from app.tenancy import install_hooks

    install_hooks(engine)
    yield engine, url
    engine.dispose()
    with admin.connect() as c:
        c.exec_driver_sql(f'DROP DATABASE "{name}" WITH (FORCE)')
    admin.dispose()


@pytest.fixture(scope="module")
def world(pg):
    """Two organizations with their own admins, analysts and incidents."""
    engine, _ = pg
    saved = m.db, m.cache
    m.db, m.cache = engine, fakeredis.FakeRedis()
    from app.tenancy import scope
    from app.worker import process

    with scope(1), engine.begin() as c:
        m.add_user(c, m.Create(name="root", password=pw, role="Admin"), org=1)
        c.exec_driver_sql("SELECT 1")
    # Platform admin flag is a pre-auth (global) attribute set by the owner.
    owner = sa.create_engine(pg[1])
    with owner.begin() as c:
        c.exec_driver_sql("UPDATE users SET platform_admin = true WHERE name = 'root'")
    owner.dispose()
    root = TestClient(m.app, headers=headers)
    assert (
        root.post("/api/login", json=dict(name="root", password=pw)).status_code == 200
    )
    org2 = root.post("/api/orgs", json=dict(name="Kurum B")).json()["id"]
    assert (
        root.post(
            "/api/users", json=dict(name="alice", password=pw, role="Analyst")
        ).status_code
        == 200
    )
    assert root.post("/api/orgs/switch", json=dict(org=org2)).status_code == 200
    assert (
        root.post(
            "/api/users", json=dict(name="bob", password=pw, role="Admin")
        ).status_code
        == 200
    )
    assert root.post("/api/orgs/switch", json=dict(org=1)).status_code == 200
    alice = TestClient(m.app, headers=headers)
    bob = TestClient(m.app, headers=headers)
    for cl, n in ((alice, "alice"), (bob, "bob")):
        assert cl.post("/api/login", json=dict(name=n, password=pw)).status_code == 200
    # Same idempotency key in both organizations must not collide.
    k = {"Idempotency-Key": "shared-key-0001", "Content-Type": "text/plain"}
    a = root.post("/api/ingest?kind=linux", content=line(12, "192.0.2.10"), headers=k)
    b = bob.post(
        "/api/ingest?kind=linux", content=line(12, "198.51.100.20", "bea"), headers=k
    )
    assert a.status_code == b.status_code == 202 and a.json()["id"] != b.json()["id"]
    while process(engine):
        pass
    yield dict(root=root, alice=alice, bob=bob, org2=org2, engine=engine)
    m.db, m.cache = saved


def ids(cl, path, key="items"):
    data = cl.get(path).json()
    rows = data[key] if isinstance(data, dict) else data
    return {x["id"] for x in rows}


def test_each_org_sees_only_its_own_detections(world):
    root, bob = world["root"], world["bob"]
    a_alerts, b_alerts = ids(root, "/api/alerts", None), ids(bob, "/api/alerts", None)
    assert a_alerts and b_alerts and not a_alerts & b_alerts
    a_inc, b_inc = ids(root, "/api/incidents"), ids(bob, "/api/incidents")
    assert a_inc and b_inc and not a_inc & b_inc
    a_text = root.get("/api/alerts").text
    assert (
        "198.51.100.20" not in a_text
        and "192.0.2.10" not in bob.get("/api/alerts").text
    )
    logs = bob.get("/api/logs").text
    assert "192.0.2.10" not in logs and "198.51.100.20" in logs


def test_direct_object_references_are_isolated(world):
    root, bob, alice = world["root"], world["bob"], world["alice"]
    foreign = next(iter(ids(root, "/api/incidents")))
    assert bob.get(f"/api/incidents/{foreign}").status_code == 404
    assert bob.get(f"/api/incidents/{foreign}/report?format=json").status_code == 404
    r = bob.patch(
        f"/api/incidents/{foreign}", json=dict(status="investigating", note="x")
    )
    assert r.status_code in (404, 409)
    assert bob.post(
        f"/api/incidents/{foreign}/evidence",
        json=dict(kind="note", label="x", content="y"),
    ).status_code in (404, 422)
    # alice (org 1 analyst) cannot reach org 2 objects either
    theirs = next(iter(ids(bob, "/api/incidents")))
    assert alice.get(f"/api/incidents/{theirs}").status_code == 404


def test_exports_reports_and_audit_are_scoped(world):
    root, bob = world["root"], world["bob"]
    assert "192.0.2.10" not in bob.get("/api/alerts/export?format=csv").text
    assert "192.0.2.10" not in bob.get("/api/incidents/export?format=json").text
    summary = bob.get(
        "/api/reports/summary?start=2026-12-01&end=2026-12-31&format=json"
    ).json()
    assert "192.0.2.10" not in str(summary)
    audit_b = bob.get("/api/audit").json()
    assert audit_b
    assert not [x for x in audit_b if x["action"] == "POST /api/orgs"]
    assert [x for x in root.get("/api/audit").json() if x["action"] == "POST /api/orgs"]
    assert "192.0.2.10" not in bob.get("/api/audit/export").text


def test_user_management_is_scoped(world):
    root, bob = world["root"], world["bob"]
    names = {x["name"] for x in bob.get("/api/users").json()}
    assert "bob" in names and "alice" not in names
    alice_id = next(
        x["id"] for x in root.get("/api/users").json() if x["name"] == "alice"
    )
    r = bob.patch(f"/api/users/{alice_id}", json=dict(role="Viewer", active=False))
    assert r.status_code == 404
    assert world["alice"].get("/api/me").status_code == 200


def test_switching_requires_membership(world):
    bob, org2 = world["bob"], world["org2"]
    assert bob.post("/api/orgs/switch", json=dict(org=1)).status_code == 404
    assert bob.post("/api/orgs/switch", json=dict(org=999)).status_code == 404
    assert [x["id"] for x in bob.get("/api/orgs").json()["items"]] == [org2]
    assert bob.post("/api/orgs", json=dict(name="Kurum X")).status_code == 403


def test_switch_rotates_session_token(world):
    """A context switch issues a new token; the previous token is revoked."""
    cl = TestClient(m.app, headers=headers)
    assert cl.post("/api/login", json=dict(name="root", password=pw)).status_code == 200
    old = cl.cookies["sid"]
    assert cl.post("/api/orgs/switch", json=dict(org=world["org2"])).status_code == 200
    new = cl.cookies["sid"]
    assert new != old and new.split(".")[0] == old.split(".")[0]
    assert cl.get("/api/me").json()["org"] == world["org2"]
    stale = TestClient(m.app, headers=headers)
    stale.cookies.set("sid", old)
    assert stale.get("/api/me").status_code == 401


def test_rule_versions_and_settings_are_per_org(world):
    root, bob = world["root"], world["bob"]
    before = root.get("/api/rules").json()
    cfg = dict(bob.get("/api/rules").json()["config"], failures=50)
    r = bob.put("/api/rules", json=cfg)
    assert r.status_code == 200
    assert root.get("/api/rules").json() == before
    assert bob.get("/api/rules").json()["config"]["failures"] == 50
    assert bob.put("/api/settings", json=dict(retention_days=7)).status_code == 200
    assert root.get("/api/settings").json()["retention_days"] == 90


def test_keys_and_sources_are_scoped(world):
    root, bob = world["root"], world["bob"]
    src = bob.post("/api/sources", json=dict(name="fw-b", kind="json")).json()
    assert {x["name"] for x in bob.get("/api/sources").json()} == {"fw-b"}
    assert root.get("/api/sources").json() == []
    assert src["key"] not in root.get("/api/keys").text
    assert root.delete(f"/api/keys/{src['key']}").status_code == 404
    assert root.post(f"/api/sources/{src['id']}/rotate").status_code == 404
    # The source key ingests into org 2 only, through the webhook.
    hook = TestClient(m.app)
    r = hook.post(
        "/api/ingest/webhook",
        json=[
            dict(
                timestamp="2026-12-17T13:00:00Z",
                action="login",
                outcome="failure",
                src_ip="203.0.113.99",
                account="zed",
            )
        ],
        headers={"Authorization": "Bearer " + src["token"]},
    )
    assert r.status_code == 202
    from app.worker import process

    while process(world["engine"]):
        pass
    assert "203.0.113.99" in bob.get("/api/logs").text
    assert "203.0.113.99" not in root.get("/api/logs").text


def test_database_fails_closed_without_org(world):
    from app.tenancy import scope

    engine = world["engine"]
    with scope(0), engine.connect() as c:
        for table in (
            "events",
            "alerts",
            "incidents",
            "settings",
            "assets",
            "rule_versions",
        ):
            assert c.execute(sa.text(f"SELECT count(*) FROM {table}")).scalar() == 0
    with scope(world["org2"]), engine.connect() as c:
        with pytest.raises(sa.exc.ProgrammingError):
            c.execute(
                sa.text(
                    "INSERT INTO assets (org_id, kind, value, criticality) "
                    "VALUES (1, 'host', 'evil', 'low')"
                )
            )


def test_websocket_session_is_bound_to_org(world):
    from app.operations import channel

    assert channel(1) != channel(world["org2"])
    with world["bob"].websocket_connect("/api/live", headers=headers) as ws:
        assert ws.receive_text() == "refresh"


def test_demo_org_is_separate_and_never_overwrites(world):
    from app.demo import build

    engine, root = world["engine"], world["root"]
    before = ids(root, "/api/incidents")
    out = build(engine, "root", events=300)
    assert out["events"] > 300 and out["alerts"] > 0 and out["assets"] == 3
    with pytest.raises(SystemExit):
        build(engine, "root", events=300)
    orgs = root.get("/api/orgs").json()["items"]
    assert [o for o in orgs if o["id"] == out["org"]][0]["demo"] is True
    assert ids(root, "/api/incidents") == before  # current org untouched
    cl = TestClient(m.app, headers=headers)
    assert cl.post("/api/login", json=dict(name="root", password=pw)).status_code == 200
    assert cl.post("/api/orgs/switch", json=dict(org=out["org"])).status_code == 200
    assets = cl.get("/api/assets").json()
    assert assets and all(a["demo"] for a in assets)
    demo_incidents = ids(cl, "/api/incidents")
    assert demo_incidents and not demo_incidents & before
    iid = min(demo_incidents)
    assert world["bob"].get(f"/api/incidents/{iid}").status_code == 404
    assert root.get(f"/api/incidents/{iid}").status_code == 404  # other org


def test_audit_hash_chain_detects_tampering(world, pg):
    """Per-organization SHA-256 chain kept by a SECURITY DEFINER trigger."""
    from concurrent.futures import ThreadPoolExecutor

    root = world["root"]
    # Concurrent audited writes must still produce one valid chain.
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(lambda i: root.get("/api/audit/export"), range(8)))
    ok = root.get("/api/audit/verify").json()
    assert ok["intact"] and ok["checked"] > 8 and len(ok["head"]) == 64
    assert world["alice"].get("/api/audit/verify").status_code == 403
    assert world["bob"].get("/api/audit/verify").json()["intact"]

    owner = sa.create_engine(pg[1])
    q = "SELECT id, target FROM audit_log WHERE org_id = 1 ORDER BY chain_seq"
    try:
        with owner.begin() as c:
            rows = c.exec_driver_sql(q).all()
            mid = rows[len(rows) // 2]
            c.exec_driver_sql(
                "UPDATE audit_log SET target = 'x' WHERE id = %s", (mid.id,)
            )
        bad = root.get("/api/audit/verify").json()
        assert not bad["intact"] and bad["broken_at"] is not None
        with owner.begin() as c:
            c.exec_driver_sql(
                "UPDATE audit_log SET target = %s WHERE id = %s", (mid.target, mid.id)
            )
            # Removing the oldest rows (retention) keeps the rest verifiable.
            c.exec_driver_sql("DELETE FROM audit_log WHERE id = %s", (rows[0].id,))
        assert root.get("/api/audit/verify").json()["intact"]
        with owner.begin() as c:  # a gap in the middle is detected
            c.exec_driver_sql("DELETE FROM audit_log WHERE id = %s", (mid.id,))
        assert not root.get("/api/audit/verify").json()["intact"]
    finally:
        owner.dispose()


# Tables with org_id that are deliberately not under RLS, and why.
RLS_EXEMPT = {
    "audit_log": "read via explicit org filter; written by trigger-maintained chain",
    "ingestion_keys": "looked up before the organization is known (bearer auth)",
    "sessions": "pre-authentication lookup; the org is the session's context",
    "memberships": "pre-authentication lookup; filtered by user and org",
    "audit_chain_head": "maintained by a SECURITY DEFINER trigger only",
}


def test_every_org_scoped_table_has_forced_rls(world, pg):
    """Structural audit: a new tenant table without RLS fails this test."""
    owner = sa.create_engine(pg[1])
    with owner.connect() as c:
        rows = c.exec_driver_sql(
            """SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                      EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
               FROM pg_class c JOIN information_schema.columns i
                 ON i.table_name = c.relname AND i.table_schema = 'public'
               WHERE i.column_name = 'org_id' AND c.relkind = 'r'"""
        ).all()
    owner.dispose()
    assert len(rows) > 20
    weak = [
        r[0] for r in rows if r[0] not in RLS_EXEMPT and not (r[1] and r[2] and r[3])
    ]
    assert weak == []


def test_pooled_connections_do_not_keep_org_context(world):
    from app.schema_v3 import e
    from app.tenancy import scope

    engine = world["engine"]
    with scope(world["org2"]), engine.connect() as c:
        assert c.scalar(sa.select(sa.func.count()).select_from(e)) > 0
    # Same pool, no context: the transaction-local setting is gone.
    for _ in range(3):
        with engine.connect() as c:
            assert c.scalar(sa.select(sa.func.count()).select_from(e)) == 0


def test_identity_endpoints_do_not_cross_organizations(world):
    root, bob = world["root"], world["bob"]
    bob_id = bob.get("/api/me").json()["id"]
    # root is Admin in org 1 (current) but bob belongs to org 2 only.
    assert root.get(f"/api/users/{bob_id}/sessions").status_code == 404
    assert root.delete(f"/api/users/{bob_id}/sessions").status_code == 404
    assert root.delete(f"/api/users/{bob_id}/mfa").status_code == 404
    assert bob.get("/api/me").status_code == 200
    # Organization-wide revocation is limited to the caller's organization.
    alice = world["alice"]
    assert bob.post("/api/orgs/sessions/revoke").status_code == 200
    assert alice.get("/api/me").status_code == 200
    assert root.get("/api/me").status_code == 200 and bob.get("/api/me").is_success
    # Security policy is per organization.
    before = root.get("/api/orgs/security").json()
    pol = dict(mfa_required=False, session_idle=600, session_lifetime=3600)
    assert bob.put("/api/orgs/security", json=pol).status_code == 200
    assert (
        root.get("/api/orgs/security").json()["session_idle"] == before["session_idle"]
    )


def test_rollup_rebuild_as_owner_stays_within_one_org(world, pg):
    """The owner role bypasses RLS (superuser); rebuild must filter itself."""
    from app import rollup
    from app.tenancy import scope, use

    owner = sa.create_engine(pg[1])
    with owner.connect() as c:
        before = dict(
            c.exec_driver_sql("SELECT org_id, events FROM rollup_state").all()
        )
    with scope(1), owner.begin() as c:
        use(c, 1)
        rollup.rebuild(c, 1)
    with owner.connect() as c:
        after = dict(c.exec_driver_sql("SELECT org_id, events FROM rollup_state").all())
        per_org = dict(
            c.exec_driver_sql("SELECT org_id, count(*) FROM events GROUP BY 1").all()
        )
    owner.dispose()
    assert after == before == per_org and len(per_org) >= 2


def test_parallel_rule_changes_and_ingest_retries(world):
    from concurrent.futures import ThreadPoolExecutor

    clients = [world["root"], world["bob"]]
    configs = [cl.get("/api/rules").json()["config"] for cl in clients]

    def change(i):
        return clients[i].put("/api/rules", json=configs[i])

    def submit(_):
        return clients[0].post(
            "/api/ingest?kind=linux",
            content=line(2, "192.0.2.65"),
            headers={"Idempotency-Key": "pg-retry-test", "Content-Type": "text/plain"},
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        changes = list(pool.map(change, range(2)))
        assert all(r.status_code == 200 for r in changes)
        assert len({cl.get("/api/rules").json()["version"] for cl in clients}) == 2
        responses = list(pool.map(submit, range(4)))
        assert all(r.status_code == 202 for r in responses)
        assert len({r.json()["id"] for r in responses}) == 1
        assert sum(bool(r.json().get("duplicate")) for r in responses) == 3

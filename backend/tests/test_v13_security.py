"""V13 final security review regressions (synthetic data, local services only)."""

# ruff: noqa: F811
import re
from pathlib import Path

from tests.test_access import m
from tests.test_tenancy_pg import pg, world  # noqa: F401
from tests.test_v10_correlation import enable
from app.worker import process

ROOT = Path(__file__).resolve().parents[2]


def mib(value):
    n, unit = re.fullmatch(r"(\d+)([km])", value).groups()
    return int(n) * (1024 if unit == "k" else 1024 * 1024)


def test_proxy_body_limits_cover_streaming_api_limits():
    """Finding V13-01: nginx allowed 16 KiB on routes whose API limit is larger,
    so ATT&CK catalog, evidence files and Sigma envelopes failed behind the proxy."""
    conf = (ROOT / "frontend" / "nginx.conf").read_text()
    limits = {}
    for pattern, body in re.findall(r"location ~ (\S+) \{(.*?)\n  \}", conf, re.S):
        size = re.search(r"client_max_body_size (\S+);", body)
        limits[pattern] = mib(size.group(1)) if size else None
    default = mib(
        re.search(r"root [^;]+;\n  client_max_body_size (\S+);", conf).group(1)
    )

    def allowed(path):
        for pattern, size in limits.items():
            if re.match(pattern, path):
                return size
        return default

    for path, api_limit in (
        ("/api/ingest", 1048576),
        ("/api/ingest/webhook", 1048576),
        ("/api/assets/import", 1048576),
        ("/api/intel/stix", 1048576),
        ("/api/intel/attack-catalog", 1048576),
        ("/api/incidents/42/evidence/files", 5 * 1024 * 1024),
        ("/api/rules/sigma/preview", 65536),
    ):
        assert allowed(path) >= api_limit, path
    assert allowed("/api/login") == 16 * 1024


def failures(account, ip, n=14, host="ctx1"):
    return "\n".join(
        f"2026-12-10T08:{i * 4:02d}:00Z {host} sshd: Failed password for {account} from {ip} port 22"
        for i in range(n)
    )


def history(account, ip, host="ctx1"):
    return "\n".join(
        f"2026-12-0{d}T09:00:00Z {host} sshd: Accepted password for {account} from {ip} port 22"
        for d in (2, 4, 6, 8)
    )


def ingest(cl, body):
    assert cl.post("/api/ingest?kind=linux", content=body).status_code == 202
    while process(m.db):
        pass


def test_context_history_is_tenant_scoped(world):
    """Another organization's successful logins never make a source familiar."""
    root, bob = world["root"], world["bob"]
    enable(bob, enabled=["auth_pressure"])
    enable(root, enabled=["auth_pressure"])
    ingest(bob, history("svc_sync", "10.30.0.5"))
    ingest(root, failures("svc_sync", "10.30.0.5"))
    found = [a for a in root.get("/api/alerts").json() if a["rule"] == "auth_pressure"]
    assert found
    for a in found:
        factors = {f["factor"] for f in (a["details"].get("context") or [])}
        assert "familiar_sources" not in factors
        assert a["severity"] != "Düşük"
    # The same history inside org 1 does make it familiar.
    ingest(root, history("svc_sync", "10.30.0.5", host="ctx2"))
    ingest(
        root, failures("svc_sync", "10.30.0.5", host="ctx2").replace("12-10", "12-11")
    )
    later = [
        a
        for a in root.get("/api/alerts").json()
        if a["rule"] == "auth_pressure"
        and "familiar_sources"
        in {f["factor"] for f in (a["details"].get("context") or [])}
    ]
    assert later


def test_suppression_cache_is_tenant_scoped(world):
    """The per-transaction suppression cache is keyed by organization (and RLS)."""
    root, bob = world["root"], world["bob"]
    ingest(bob, failures("erin", "203.0.113.77", n=12, host="sup1"))
    first = [a for a in bob.get("/api/alerts").json() if a["rule"] == "brute_force"]
    assert first
    for a in first:
        res = bob.post(
            f"/api/alerts/{a['id']}/suppress", json=dict(days=1, reason="org 2 test")
        )
        assert res.status_code in (200, 201), res.text
        # Closing lets a new match open a new alert unless suppressed.
        bob.patch(f"/api/incidents/{a['id']}", json=dict(status="closed"))
    later = failures("erin", "203.0.113.77", n=12, host="sup1").replace(
        "12-10", "12-12"
    )
    ingest(bob, later)
    ingest(root, later)
    org2 = [a for a in bob.get("/api/alerts").json() if a["rule"] == "brute_force"]
    org1 = [a for a in root.get("/api/alerts").json() if a["rule"] == "brute_force"]
    assert len(org2) == len(first) and all(
        x["id"] in {a["id"] for a in first} for x in org2
    )
    assert org1, "a suppression in another organization must not hide this alert"


def test_known_user_from_new_address_can_log_in(world):
    """Finding V13-05: the new-address notice was written without an
    organization, violating RLS and the foreign key, so login returned 500."""
    from fastapi.testclient import TestClient
    from tests.test_access import headers, pw
    from app.schema_v5 import notices
    from app.tenancy import scope
    import sqlalchemy as sa

    first = TestClient(m.app, headers=dict(headers, **{"X-Real-IP": "198.51.100.10"}))
    assert (
        first.post("/api/login", json=dict(name="alice", password=pw)).status_code
        == 200
    )
    other = TestClient(m.app, headers=dict(headers, **{"X-Real-IP": "203.0.113.200"}))
    res = other.post("/api/login", json=dict(name="alice", password=pw))
    assert res.status_code == 200, res.text
    with scope(1), m.db.connect() as c:
        texts = c.scalars(sa.select(notices.c.message)).all()
    assert any("203.0.113.200" in t for t in texts)


def test_insights_lock_does_not_block_new_alert_links(pg, world):
    """Insights locks alerts while the worker links new events to them.

    Found under load (deadlock between insights and the worker): the lock
    must be FOR NO KEY UPDATE so the foreign key check on alert_events
    (FOR KEY SHARE) does not wait."""
    import sqlalchemy as sa

    from app.insights import lock_alerts
    from app.schema_v3 import e
    from app.schema_v4 import alerts, links
    from app.tenancy import scope

    engine, _ = pg
    ingest(world["root"], failures("lock", "198.51.100.44", n=12, host="lock1"))
    with scope(1), engine.connect() as c:
        aid = c.scalar(sa.select(sa.func.max(alerts.c.id)))
        raw = c.scalar(
            sa.select(e.c.raw_id)
            .where(
                ~e.c.raw_id.in_(
                    sa.select(links.c.raw_id).where(links.c.alert_id == aid)
                )
            )
            .limit(1)
        )
    assert aid and raw
    with scope(1), engine.connect() as holder:
        tx = holder.begin()
        assert lock_alerts(holder, [aid])
        with engine.connect() as probe:
            # Serialized with the worker's detection lock.
            assert (
                probe.scalar(sa.text("SELECT pg_try_advisory_xact_lock(480034)"))
                is False
            )
            probe.rollback()
        with engine.connect() as other:
            with other.begin():
                other.exec_driver_sql("SET LOCAL lock_timeout = '2s'")
                other.execute(links.insert().values(alert_id=aid, raw_id=raw))
                other.rollback()
        tx.rollback()

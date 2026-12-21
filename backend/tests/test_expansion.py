"""Synthetic Phase 3.5 regression fixtures."""

# ruff: noqa: F811,F401
from datetime import datetime, timedelta, timezone
from time import perf_counter
import sqlalchemy as sa
from tests.test_access import client, login, m
from tests.test_v10_correlation import alerts, enable, fails
from tests.test_v9 import ingest
from app.schema_v3 import b, e, r
from app.schema_v4 import links
from app.schema_v8 import alerts as a, cases
from app.custom_rules import Definition, persisted_matches
from app import correlation
from types import SimpleNamespace

T = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_pressure_late_success_duplicate(client):
    login(client)
    enable(client, enabled=["auth_pressure"])
    ingest(
        client,
        "linux",
        "2026-12-17T07:22:00Z web01 sshd: Accepted password for mallory from 192.0.2.66 port 22",
    )
    lines = fails(5)
    ingest(client, "linux", "\n".join(lines[:4] + lines[:2]))
    assert not any(x["rule"] == "auth_pressure" for x in alerts(client))
    ingest(client, "linux", lines[-1])
    hits = [x for x in alerts(client) if x["rule"] == "auth_pressure"]
    assert len(hits) == 1 and hits[0]["details"]["failures"] == 5
    assert hits[0]["details"]["followed_by_success"]


def test_custom_stream_complete():
    db = sa.create_engine("sqlite://")
    e.metadata.create_all(db)
    rule = Definition(
        key="rare",
        title="Rare observation",
        conditions=[dict(field="action", value="hit")],
        group_by="host",
        threshold=1,
        window_seconds=3600,
    )
    with db.begin() as c:
        for offset in range(0, 100000, 1000):
            c.execute(
                e.insert(),
                [
                    dict(
                        raw_id=i,
                        host="node",
                        action="hit" if i == 1 else "ordinary",
                        occurred_at=T + timedelta(microseconds=i),
                    )
                    for i in range(offset + 1, offset + 1001)
                ],
            )
            if offset + 1000 in (10000, 50000, 100000):
                start = perf_counter()
                assert list(
                    persisted_matches(c, rule, {1}, T, T + timedelta(hours=1))
                ) == [("node", (1, [1]))]
                print("SCAN", offset + 1000, round(1000 * (perf_counter() - start), 2))


def test_beyond_200_entities_and_1000_groups(client):
    login(client)
    enable(client, enabled=["corr_cross_source"])
    with m.db.begin() as c:
        for kind in ["linux", "nginx"]:
            c.execute(b.insert().values(id=kind, kind=kind))
        ids = range(1, 1003)
        c.execute(
            r.insert(),
            [dict(id=i, line=i, batch="nginx" if i == 1 else "linux") for i in ids],
        )
        c.execute(
            e.insert(), [dict(raw_id=i, account="zzzz", occurred_at=T) for i in ids]
        )
        c.execute(
            a.insert(),
            [
                dict(
                    id=i,
                    version=1,
                    rule="brute_force",
                    dimension="account",
                    group_key="zzzz",
                    anchor=i,
                    occurred_at=T,
                    score=50,
                )
                for i in ids
            ],
        )
        c.execute(
            cases.insert(),
            [dict(id=i, groups=[], first_seen=T, last_seen=T) for i in ids],
        )
        c.execute(links.insert(), [dict(alert_id=i, raw_id=i) for i in ids])
        fresh = [
            SimpleNamespace(account=key, src_ip=None, host=None, occurred_at=T)
            for key in [str(i) for i in range(201)] + ["zzzz"]
        ]
        results = correlation.run(
            c, SimpleNamespace(disabled=[], correlation_seconds=0), 1, fresh, []
        )
        assert len(results) == 1
        details = c.scalar(sa.select(a.c.details).where(a.c.id == results[0][0]))
        assert details["group_count"] == 1002 and details["sources"] == [
            "linux",
            "nginx",
        ]
        assert details["raw_links_truncated"] and details["evidence_truncated"]


def test_stop_controls_and_recovery(client):
    from tests.test_v10_governance import run_needing_approval, incident

    login(client)
    rid = run_needing_approval(client, incident(client))
    url = "/api/response/stop"
    action = dict(action="notify_admins", reason="Testing response")
    assert (
        client.put(url, json=dict(active=True, reason="Maintenance")).status_code == 200
    )
    assert client.post("/api/response/actions", json=action).status_code == 409
    assert client.post(f"/api/playbooks/runs/{rid}/approve").status_code == 409
    assert (
        client.put(
            "/api/response/settings", json=dict(dry_run=False, protected_networks=[])
        ).status_code
        == 409
    )
    assert client.put("/api/governance", json={"approval_hours": 5}).is_success
    assert client.get("/api/response/settings").json()["stop"]["active"]
    ingest(client, "linux", "\n".join(fails(12)))
    assert alerts(client)
    assert client.put(url, json=dict(active=False, reason="Checked")).status_code == 200
    assert client.get("/api/response/settings").json()["dry_run"]
    assert client.post("/api/response/actions", json=action).is_success


def test_sigma_preview_and_synthetic_test(client):
    login(client)
    url = "/api/rules/sigma/preview"
    doc = """title: Synthetic activity
name: fixture_one
license: CC0
logsource: {category: normalized}
level: high
detection:
  selection:
    SourceIp|cidr: 192.0.2.0/24
    User: [test, lab]
    action|contains: log
  condition: selection
"""
    result = client.post(url, json=doc)
    assert result.is_success and result.json()["severity"] == "Yüksek"
    events = [
        dict(timestamp=T.isoformat(), action="login", src_ip=ip, account="lab")
        for ip in ["192.0.2.9", "198.51.100.9"]
    ]
    tested = client.post(
        "/api/rules/custom/test", json=dict(definition=result.json(), events=events)
    )
    assert tested.json()["matched_events"] == 1
    for data in [
        doc + "title: duplicate",
        doc.replace("selection\n", "other\n"),
        doc.replace("User", "Wrong"),
        doc.replace("contains", "re"),
        doc.replace("test, lab", "'*'"),
        "a: &x [*x]",
        "!!python/object:fixture {}",
        "[" * 8 + "]" * 8,
        "a" * 33000,
    ]:
        assert client.post(url, json=data).status_code == 422

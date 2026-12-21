"""V9 features on SQLite: assets, ingestion, hunting, custom rules, analytics."""

# ruff: noqa: F811
import json

import sqlalchemy as sa

from tests.test_access import client, login, m, send_lines, ssh  # noqa: F401


def ingest(client, kind, body, **kw):
    from app.worker import process

    r = client.post(f"/api/ingest?kind={kind}", content=body, **kw)
    assert r.status_code == 202, r.text
    while process(m.db):
        pass
    return r.json()


def window(**extra):
    return dict(start="2026-12-01T00:00:00Z", end="2026-12-31T00:00:00Z", **extra)


def test_asset_inventory_context_and_detail(client):
    login(client)
    r = client.post(
        "/api/assets",
        json=dict(
            kind="host",
            value="Web01",
            criticality="critical",
            name="Web sunucusu",
            category="webapp",
            os="Ubuntu 24.04",
            owner="Web ekibi",
            environment="production",
            tags=["DMZ", "dmz", "pci"],
        ),
    )
    assert r.status_code == 200
    aid = r.json()["id"]
    send_lines(
        client,
        *[
            f"2026-12-17T12:00:0{i}Z web01 sshd: Failed password for root from 192.0.2.9 port 22"
            for i in range(5)
        ],
    )
    items = client.get("/api/assets").json()
    a = next(x for x in items if x["id"] == aid)
    assert (
        a["tags"] == ["dmz", "pci"]
        and a["name"] == "Web sunucusu"
        and a["category"] == "webapp"
    )
    assert a["last_seen"] and a["status"] in ("healthy", "watch", "at_risk")
    detail = client.get(f"/api/assets/{aid}").json()
    assert len(detail["timeline"]) == 5 and detail["asset"]["os"] == "Ubuntu 24.04"
    assert client.get("/api/assets/9999").status_code == 404
    bad = client.put(
        f"/api/assets/{aid}", json=dict(kind="host", value="web01", criticality="nope")
    )
    assert bad.status_code == 422
    ok = client.put(
        f"/api/assets/{aid}",
        json=dict(
            kind="host",
            value="web01",
            criticality="high",
            name="Web",
            category="server",
        ),
    )
    assert ok.status_code == 200
    audit = client.get("/api/audit?category=asset").json()
    assert audit and audit[0]["changes"]["after"]["criticality"] == "high"


def test_csv_and_syslog_ingestion(client):
    login(client)
    csv = "timestamp,action,outcome,src_ip,account\n2026-12-17T10:00:00Z,login,failure,192.0.2.50,ada\n2026-12-17T10:00:05Z,login,success,192.0.2.50,ada\n"
    res = ingest(client, "csv", csv)
    assert res["total"] == 2
    logs = client.get("/api/logs").text
    assert "192.0.2.50" in logs
    bad = client.post("/api/ingest?kind=csv", content="foo,bar\n1,2\n")
    assert bad.status_code == 422
    sys5424 = "<38>1 2026-12-17T11:00:00Z bastion sshd 123 - - Failed password for eve from 192.0.2.77 port 22"
    sys3164 = "<38>Dec 17 11:00:01 bastion sshd[1]: Failed password for eve from 192.0.2.77 port 22"
    ingest(client, "syslog", sys5424 + "\n" + sys3164)
    assert not client.get("/api/logs?status=error").json()["items"]
    assert "192.0.2.77" in client.get("/api/logs").text


def test_sources_keys_rotation_and_webhook(client):
    login(client)
    src = client.post(
        "/api/sources",
        json=dict(name="app-auth", kind="json", description="Uygulama girişleri"),
    )
    assert src.status_code == 200
    s = src.json()
    assert (
        client.post("/api/sources", json=dict(name="app-auth", kind="json")).status_code
        == 409
    )
    from fastapi.testclient import TestClient

    hook = TestClient(m.app)
    body = [
        dict(
            timestamp="2026-12-17T09:00:00Z",
            action="login",
            outcome="failure",
            src_ip="192.0.2.60",
            account="bob",
        )
    ]
    auth = {"Authorization": "Bearer " + s["token"]}
    assert hook.post("/api/ingest/webhook", json=body, headers=auth).status_code == 202
    assert (
        hook.post("/api/ingest/webhook", content=b"{bad", headers=auth).status_code
        == 422
    )
    assert (
        hook.post("/api/ingest/webhook", json=[1, 2], headers=auth).status_code == 422
    )
    assert hook.post("/api/ingest/webhook", json=body).status_code in (401, 403)
    listed = client.get("/api/sources").json()[0]
    assert (
        listed["events"] == 1
        and listed["health"] == "ok"
        and listed["active_keys"] == 1
    )
    rotated = client.post(f"/api/sources/{s['id']}/rotate").json()
    assert rotated["token"] != s["token"] and rotated["grace_minutes"] == 60
    # old key still valid during the grace period, new key works too
    assert hook.post("/api/ingest/webhook", json=body, headers=auth).status_code == 202
    assert (
        hook.post(
            "/api/ingest/webhook",
            json=body,
            headers={"Authorization": "Bearer " + rotated["token"]},
        ).status_code
        == 202
    )
    assert client.post(f"/api/sources/{s['id']}/disable").status_code == 200
    assert hook.post("/api/ingest/webhook", json=body, headers=auth).status_code == 403


def test_hunt_search_filters_export_and_validation(client):
    login(client)
    send_lines(
        client,
        ssh("00:00", 12, ip="192.0.2.31", account="ada"),
        ssh("00:30", 1, ip="198.51.100.4", account="zed"),
    )
    q = window(
        conditions=[
            dict(field="src_ip", op="eq", value="192.0.2.31"),
            dict(field="outcome", op="eq", value="failure"),
        ]
    )
    res = client.post("/api/hunt/search", json=q).json()
    assert res["total"] >= 1 and all(x["src_ip"] == "192.0.2.31" for x in res["items"])
    assert res["items"][0]["alerts"] and res["timeline"]
    anyq = window(
        match="any", conditions=[dict(field="account", op="in", value=["ada", "zed"])]
    )
    assert client.post("/api/hunt/search", json=anyq).json()["total"] >= 2
    none = window(
        conditions=[dict(field="account", op="contains", value="%' OR 1=1 --")]
    )
    assert client.post("/api/hunt/search", json=none).json()["total"] == 0
    for bad in (
        window(conditions=[dict(field="raw", op="eq", value="x")]),
        window(conditions=[dict(field="src_ip", op="eq", value="not-an-ip")]),
        dict(start="2020-01-01T00:00:00Z", end="2026-01-01T00:00:00Z"),
        window(conditions=[dict(field="account", op="eq", value="a")] * 11),
        window(size=1000),
    ):
        assert client.post("/api/hunt/search", json=bad).status_code == 422
    csv = client.post("/api/hunt/search?format=csv", json=q)
    assert csv.status_code == 200 and "192.0.2.31" in csv.text
    saved = client.post("/api/hunt/saved", json=dict(name="SSH ada", query=q)).json()
    assert [x["name"] for x in client.get("/api/hunt/saved").json()] == ["SSH ada"]
    assert client.delete(f"/api/hunt/saved/{saved['id']}").status_code == 200
    raw = res["items"][0]["raw_id"]
    inc = client.post(
        "/api/hunt/incident",
        json=dict(title="Avdan vaka", severity="Yüksek", raw_ids=[raw]),
    )
    assert inc.status_code == 200
    detail = client.get(f"/api/incidents/{inc.json()['id']}").json()
    assert raw in detail["evidence"] or any(
        i.get("raw_id") == raw for i in detail["items"]
    )
    assert (
        client.post(
            "/api/hunt/incident",
            json=dict(title="Yok", severity="Orta", raw_ids=[999999]),
        ).status_code
        == 404
    )


RULE = dict(
    key="vpn_failures",
    title="VPN parola denemeleri",
    severity="Yüksek",
    mitre=["T1110"],
    conditions=[
        dict(field="action", op="eq", value="vpn_login"),
        dict(field="outcome", op="eq", value="failure"),
    ],
    group_by="account",
    distinct="src_ip",
    threshold=3,
    window_seconds=600,
)


def vpn(i, ip, account="ada", outcome="failure"):
    return json.dumps(
        dict(
            timestamp=f"2026-12-17T08:0{i}:00Z",
            action="vpn_login",
            outcome=outcome,
            src_ip=ip,
            account=account,
        )
    )


def test_custom_rule_test_publish_fire_toggle_rollback(client):
    login(client)
    events = [json.loads(vpn(i, f"192.0.2.{i}")) for i in range(1, 4)]
    t = client.post(
        "/api/rules/custom/test", json=dict(definition=RULE, events=events)
    ).json()
    assert t["matched_events"] == 3 and t["alerts"][0]["group"] == "ada"
    t2 = client.post(
        "/api/rules/custom/test",
        json=dict(definition=dict(RULE, threshold=4), events=events),
    ).json()
    assert t2["alerts"] == []
    assert (
        client.post(
            "/api/rules/custom", json=dict(definition=dict(RULE, key="Bad Key"))
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/rules/custom", json=dict(definition=dict(RULE, mitre=["X1"]))
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/rules/custom", json=dict(definition=dict(RULE, python="import os"))
        ).status_code
        == 422
    )
    v1 = client.post("/api/rules/custom", json=dict(definition=RULE, note="ilk")).json()
    assert v1["version"] == 1
    ingest(client, "json", "\n".join(vpn(i, f"192.0.2.{i}") for i in range(1, 4)))
    fired = [
        a for a in client.get("/api/alerts").json() if a["rule"].startswith("custom:")
    ]
    assert (
        len(fired) == 1 and fired[0]["observed"] == 3 and fired[0]["group_key"] == "ada"
    )
    assert fired[0]["details"]["custom_rule"] == {"key": "vpn_failures", "version": 1}
    v2 = client.post(
        "/api/rules/custom", json=dict(definition=dict(RULE, threshold=10))
    ).json()
    assert v2["version"] == 2
    off = client.post("/api/rules/custom/vpn_failures/toggle").json()
    assert off["enabled"] is False and off["version"] == 3
    back = client.post("/api/rules/custom/vpn_failures/rollback/1").json()
    hist = client.get("/api/rules/custom/vpn_failures").json()
    assert (
        back["version"] == 4
        and hist[0]["definition"]["threshold"] == 3
        and hist[0]["current"]
    )
    assert [x["current"] for x in hist].count(True) == 1
    listed = client.get("/api/rules/custom").json()
    assert listed["items"][0]["alerts_30d"] == 1 and any(
        b["key"] == "brute_force" for b in listed["builtin"]
    )
    stats = client.get("/api/rules/stats").json()["items"]
    assert any(x["rule"].startswith("custom:") for x in stats)


def test_builtin_rule_can_be_disabled(client):
    login(client)
    cfg = dict(client.get("/api/rules").json()["config"], disabled=["brute_force"])
    assert client.put("/api/rules", json=cfg).status_code == 200
    items = send_lines(client, ssh("00:00", 12, ip="192.0.2.88"))
    assert not [x for x in items if x["rule"] == "brute_force"]
    assert (
        client.put("/api/rules", json=dict(cfg, disabled=["nope"])).status_code == 422
    )


def test_signature_analytics(client):
    login(client)
    win = [
        dict(
            Id=1102,
            MachineName="dc01",
            TimeCreated="2026-12-17T07:00:00Z",
            Properties=[],
        ),
        dict(
            Id=4732,
            MachineName="dc01",
            TimeCreated="2026-12-17T07:01:00Z",
            Properties=[],
        ),
        dict(
            Id=7045,
            MachineName="dc01",
            TimeCreated="2026-12-17T07:02:00Z",
            Properties=[],
        ),
    ]
    ingest(client, "windows", "\n".join(json.dumps(x) for x in win))
    lines = [
        "2026-12-17T07:10:00Z web01 sudo: mallory : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo mallory",
        "2026-12-17T07:11:00Z web01 sudo: mallory : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/systemctl stop auditd",
        "2026-12-17T07:12:00Z web01 sudo: ops : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update",
    ]
    ingest(client, "linux", "\n".join(lines))
    rules = {(a["rule"], a["group_key"]) for a in client.get("/api/alerts").json()}
    assert {
        ("admin_tampering", "dc01"),
        ("privilege_change", "dc01"),
        ("service_install", "dc01"),
    } <= rules
    assert {("privilege_change", "web01"), ("admin_tampering", "web01")} <= rules
    alerts = [
        a for a in client.get("/api/alerts").json() if a["rule"] == "privilege_change"
    ]
    assert all(a["details"]["basis"] == "signature" for a in alerts)


def test_unusual_login_time_is_statistical(client):
    login(client)
    usual = [
        json.dumps(
            dict(
                timestamp=f"2026-12-{d:02d}T09:15:00Z",
                action="login",
                outcome="success",
                account="ayse",
                src_ip="192.0.2.5",
            )
        )
        for d in range(1, 22)
    ]
    ingest(client, "json", "\n".join(usual))
    assert not [
        a for a in client.get("/api/alerts").json() if a["rule"] == "unusual_login_time"
    ]
    odd = json.dumps(
        dict(
            timestamp="2026-12-22T03:15:00Z",
            action="login",
            outcome="success",
            account="ayse",
            src_ip="192.0.2.5",
        )
    )
    ingest(client, "json", odd)
    hits = [
        a for a in client.get("/api/alerts").json() if a["rule"] == "unusual_login_time"
    ]
    assert (
        len(hits) == 1
        and hits[0]["details"]["basis"] == "statistical"
        and hits[0]["severity"] == "Orta"
    )


def test_multiple_threats_on_one_asset(client):
    login(client)
    client.post(
        "/api/assets", json=dict(kind="host", value="dc01", criticality="critical")
    )
    win = [
        dict(
            Id=i,
            MachineName="dc01",
            TimeCreated=f"2026-12-17T07:0{n}:00Z",
            Properties=[],
        )
        for n, i in enumerate((1102, 4732, 7045))
    ]
    ingest(client, "windows", "\n".join(json.dumps(x) for x in win))
    ingest(
        client,
        "windows",
        json.dumps(
            dict(
                Id=4720,
                MachineName="dc01",
                TimeCreated="2026-12-17T07:09:00Z",
                Properties=[],
            )
        ),
    )
    multi = [
        a for a in client.get("/api/alerts").json() if a["rule"] == "asset_multi_threat"
    ]
    assert len(multi) == 1 and multi[0]["observed"] >= 3


def incident_for(client, ip="192.0.2.140", account="ada"):
    send_lines(client, ssh("00:00", 12, ip=ip, account=account))
    return client.get("/api/incidents").json()["items"][0]["id"]


def test_investigation_workspace_tasks_comments_links_meta(client):
    login(client)
    a = incident_for(client)
    b = incident_for(client, ip="192.0.2.141", account="bea")
    assert a != b
    t = client.post(
        f"/api/incidents/{a}/tasks", json=dict(title="IP geçmişini incele")
    ).json()
    assert (
        client.patch(
            f"/api/incidents/{a}/tasks/{t['id']}", json=dict(done=True)
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/incidents/{b}/tasks/{t['id']}", json=dict(done=True)
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/incidents/{a}/comments", json=dict(text="İç not")
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/incidents/{a}/links", json=dict(other=b, relation="related")
        ).status_code
        == 200
    )
    assert (
        client.post(f"/api/incidents/{b}/links", json=dict(other=a)).status_code == 409
    )
    assert (
        client.post(f"/api/incidents/{a}/links", json=dict(other=a)).status_code == 422
    )
    meta = client.patch(
        f"/api/incidents/{a}/meta", json=dict(priority="P1", tags=["VPN", "vpn", "dış"])
    )
    assert meta.json() == dict(priority="P1", tags=["dış", "vpn"])
    ws = client.get(f"/api/incidents/{a}/workspace").json()
    assert ws["tasks"][0]["done"] and ws["tasks"][0]["done_by"] == "root"
    assert ws["links"][0]["other"] == b and ws["priority"] == "P1"
    assert (
        ws["sla"]["due"]
        and ws["activity"]
        and ws["metrics"]["time_to_detect_minutes"] is not None
    )
    assert any(
        p["name"] == "Kaba kuvvet incelemesi"
        for p in client.get("/api/playbooks").json()
    )
    ws = client.get(f"/api/incidents/{a}/workspace").json()
    assert any(p["name"] == "Kaba kuvvet incelemesi" for p in ws["playbooks"])
    hist = client.get(f"/api/incidents/{a}").json()["timeline"]
    assert any("İç not" in x["text"] for x in hist)


def test_escalate_merge_and_sla(client):
    login(client)
    a = incident_for(client)
    b = incident_for(client, ip="192.0.2.142", account="cem")
    sev = client.get(f"/api/incidents/{a}").json()["incident"]["severity"]
    up = client.post(f"/api/incidents/{a}/escalate", json=dict(reason="Kritik sunucu"))
    assert up.status_code == 200 and up.json()["severity"] != sev or sev == "Kritik"
    assert client.get("/api/notifications").status_code == 200
    merged = client.post(
        f"/api/incidents/{b}/merge", json=dict(into=a, note="Aynı saldırgan")
    )
    assert merged.status_code == 200
    assert (
        client.post(f"/api/incidents/{b}/tasks", json=dict(title="x y")).status_code
        == 409
    )
    assert client.get(f"/api/incidents/{b}/workspace").json()["merged_into"] == a
    sla = client.get("/api/sla").json()
    assert sla["active"] >= 1 and "compliance" in sla
    # events are from 2026-12-17: incidents are already past their SLA → one breach note each
    from app.notify import sla_sweep
    from app.tenancy import scope

    with scope(1), m.db.begin() as c:
        first = sla_sweep(c)
    with scope(1), m.db.begin() as c:
        assert sla_sweep(c) == 0
    assert first >= 1
    sla = client.get("/api/sla").json()
    assert sla["overdue_count"] >= 1
    assert sum(w["active"] for w in sla["workload"]) == sla["active"]
    assert sum(w["overdue"] for w in sla["workload"]) == sla["overdue_count"]


def test_playbook_dry_run_approval_cancel_idempotency(client):
    login(client)
    a = incident_for(client)
    pb = next(
        p
        for p in client.get("/api/playbooks").json()
        if p["name"] == "Kaba kuvvet incelemesi"
    )
    dry = client.post(
        f"/api/playbooks/{pb['id']}/run", json=dict(incident=a, dry_run=True)
    ).json()
    runs = client.get(f"/api/playbooks/runs?incident={a}").json()
    assert runs[0]["dry_run"] and {x["result"] for x in runs[0]["log"]} <= {
        "simulated",
        "skipped",
        "waiting",
    }
    assert not client.get(f"/api/incidents/{a}/workspace").json()["tasks"]
    again = client.post(
        f"/api/playbooks/{pb['id']}/run", json=dict(incident=a, dry_run=True)
    ).json()
    assert again["id"] == dry["id"] and again.get("duplicate")
    real = client.post(
        f"/api/playbooks/{pb['id']}/run", json=dict(incident=a, dry_run=False)
    ).json()
    ws = client.get(f"/api/incidents/{a}/workspace").json()
    assert len(ws["tasks"]) == 2
    sev = client.get(f"/api/incidents/{a}").json()["incident"]["severity"]
    if real["status"] == "waiting_approval":
        assert sev in ("Yüksek", "Kritik")
        ok = client.post(f"/api/playbooks/runs/{real['id']}/approve").json()
        assert ok["status"] == "completed"
        acts = client.get("/api/response/actions").json()
        items = acts["items"] if isinstance(acts, dict) else acts
        restrict = [x for x in items if x["action"] == "restrict_ip"]
        # dry-run response mode is on by default: nothing is enforced
        assert restrict and restrict[0]["status"] in (
            "simulated",
            "pending_approval",
            "blocked",
        )
    else:
        assert real["status"] == "completed"
    assert len(client.get(f"/api/incidents/{a}/workspace").json()["tasks"]) == 2
    assert client.post(f"/api/playbooks/runs/{real['id']}/cancel").status_code == 409
    bad = dict(
        name="Kötü", trigger=dict(), steps=[dict(type="shell", title="rm -rf /")]
    )
    assert client.post("/api/playbooks", json=bad).status_code == 422


def test_notification_prefs_and_ssrf_guard(client, monkeypatch):
    login(client)
    assert (
        client.put(
            "/api/notifications/prefs",
            json=dict(min_severity="Kritik", assignments=False, sla=True),
        ).status_code
        == 200
    )
    assert client.get("/api/notifications/prefs").json()["min_severity"] == "Kritik"
    from app import notify

    for url in (
        "http://hooks.example.com/x",
        "https://127.0.0.1/x",
        "https://10.0.0.5/x",
        "https://169.254.169.254/latest/meta-data",
        "https://user:pw@hooks.example.com/x",
        "https://hooks.example.com:8443/x",
        "https://localhost/x",
        "https://[::1]/x",
    ):
        r = client.post(
            "/api/notifications/channels",
            json=dict(kind="webhook", name="hook", target=url),
        )
        assert r.status_code == 422, url
    monkeypatch.setattr(notify, "resolve", lambda host: {"10.1.2.3"})
    assert (
        client.post(
            "/api/notifications/channels",
            json=dict(
                kind="webhook", name="dns", target="https://internal.example.com/x"
            ),
        ).status_code
        == 422
    )
    monkeypatch.setattr(notify, "resolve", lambda host: {"93.184.216.34"})
    ok = client.post(
        "/api/notifications/channels",
        json=dict(
            kind="webhook",
            name="ok",
            target="https://hooks.example.com/x",
            enabled=True,
            min_severity="Yüksek",
        ),
    )
    assert ok.status_code == 200
    sent = []
    monkeypatch.setattr(
        notify, "transport", lambda ch, subj, payload: sent.append(subj)
    )
    from app.tenancy import scope

    with scope(1), m.db.begin() as c:
        notify.queue(c, "Kritik olay", "Kritik", "threat:1")
        notify.queue(c, "Kritik olay", "Kritik", "threat:1")
        notify.queue(c, "Düşük olay", "Düşük", "threat:2")
        notify.flush(c)
    # external notifications are off by default: nothing is sent
    assert sent == []
    listed = client.get("/api/notifications/channels").json()
    assert [d["status"] for d in listed["deliveries"]] == ["skipped"] and listed[
        "external_enabled"
    ] is False
    monkeypatch.setenv("CS_EXTERNAL_NOTIFICATIONS", "1")
    with scope(1), m.db.begin() as c:
        notify.queue(c, "İkinci", "Kritik", "threat:3")
        notify.flush(c)
    assert sent == ["İkinci"]


def test_retried_batch_does_not_duplicate_events(client):
    """An operator retry of a batch whose events already exist is idempotent."""
    from app import worker
    from app.schema_v3 import b, e

    login(client)
    bid = ingest(client, "json", '{"action":"a","timestamp":"2026-01-01"}\n' * 3)["id"]
    with m.db.connect() as c:
        assert c.scalar(sa.select(sa.func.count()).select_from(e)) == 3
    with m.db.begin() as c:
        c.execute(b.update().where(b.c.id == bid).values(state="failed"))
    assert client.post(f"/api/batches/{bid}/retry").is_success
    assert worker.process(m.db)
    with m.db.connect() as c:
        assert c.scalar(sa.select(b.c.state).where(b.c.id == bid)) == "done"
        assert c.scalar(sa.select(sa.func.count()).select_from(e)) == 3


def test_audit_changes_are_redacted():
    from app.main import redact

    out = redact(
        dict(
            before=dict(password="x", name="a", nested=[dict(api_key="k", ok=1)]),
            after=dict(token="t", password=None),
        )
    )
    assert out["before"]["password"] == "[redacted]"
    assert out["before"]["name"] == "a"
    assert out["before"]["nested"][0] == dict(api_key="[redacted]", ok=1)
    assert out["after"] == dict(token="[redacted]", password=None)


def test_audit_retention_is_dry_run_by_default(client):
    from datetime import datetime, timedelta, timezone

    from app.maintenance import audit_retention
    from app.schema_v9 import audit

    old = datetime.now(timezone.utc) - timedelta(days=400)
    with m.db.begin() as c:
        c.execute(
            audit.insert().values(
                org_id=1,
                at=old,
                actor="x",
                action="GET /",
                target="",
                ip="",
                status=200,
                request_id="r",
            )
        )
        before = c.scalar(sa.select(sa.func.count()).select_from(audit))
    report = audit_retention(m.db)
    assert [x for x in report if x["org"] == 1][0]["expired"] == 1
    with m.db.connect() as c:
        assert c.scalar(sa.select(sa.func.count()).select_from(audit)) == before
    audit_retention(m.db, apply=True)
    with m.db.connect() as c:
        assert c.scalar(sa.select(sa.func.count()).select_from(audit)) == before - 1


def test_compliance_overview_is_a_scoped_self_assessment(client):
    login(client)
    d = client.get("/api/compliance").json()
    assert "sertifika" in d["disclaimer"]
    assert sum(d["summary"].values()) == len(d["controls"])
    assert {"iso", "nist", "cis", "status"} <= set(d["controls"][0])
    assert d["evidence"]["audit_records_30d"] >= 1


def test_platform_admin_flag_via_maintenance(client):
    from app.maintenance import platform_admin
    from app.schema_v9 import users as u9

    assert platform_admin(m.db, "ROOT")
    assert not platform_admin(m.db, "nobody")
    with m.db.connect() as c:
        assert c.scalar(sa.select(u9.c.platform_admin).where(u9.c.name == "root"))


def test_asset_csv_import_validates_and_never_overwrites_by_default(client):
    login(client)
    body = (
        "kind,value,name,category,criticality,environment,tags\n"
        "host,imp-01,Import 1,server,high,production,a;b\n"
        "ip,192.0.2.77,,network,low,test,\n"
    )
    h = {"Content-Type": "text/csv"}
    assert client.post("/api/assets/import", content=body, headers=h).json() == dict(
        created=2, updated=0, skipped=0
    )
    again = body.replace("high", "critical")
    assert (
        client.post("/api/assets/import", content=again, headers=h).json()["skipped"]
        == 2
    )
    items = {a["value"]: a for a in client.get("/api/assets").json()}
    assert items["imp-01"]["criticality"] == "high" and items["imp-01"]["tags"] == [
        "a",
        "b",
    ]
    r = client.post("/api/assets/import?update=true", content=again, headers=h)
    assert r.json()["updated"] == 2
    assert {a["value"]: a for a in client.get("/api/assets").json()}["imp-01"][
        "criticality"
    ] == "critical"
    bad = "kind,value,criticality\nhost,ok-1,high\nplanet,x,high\n"
    r = client.post("/api/assets/import", content=bad, headers=h)
    assert r.status_code == 422 and r.json()["detail"]["rows"][0]["line"] == 3
    assert "ok-1" not in {a["value"] for a in client.get("/api/assets").json()}

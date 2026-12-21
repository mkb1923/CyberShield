# ruff: noqa: F811  (the shared "client" fixture is imported from test_access)
"""Revision 008 tests: detection engine, risk, incidents, intelligence,
response safeguards, authorization, observability and reporting.

All security events are synthetic and generated locally.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from test_access import client, headers, login, m, pw, send_lines, ssh  # noqa: F401

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


def nginx(path, status=200, ip="198.51.100.7", at=NOW, method="GET", user="-"):
    stamp = at.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (
        f'{ip} - {user} [{stamp}] "{method} {path} HTTP/1.1" {status} 512 "-" "curl/8"'
    )


def alerts(client, **params):
    return client.get("/api/alerts", params=params).json()


def make_user(client, name, role):
    res = client.post("/api/users", json=dict(name=name, role=role, password=pw))
    assert res.is_success, res.text


# --------------------------------------------------------------------------
# Signature engine (pure functions)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path,category",
    [
        (
            "/item?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
            "sql_injection",
        ),
        ("/login?user=admin'%20OR%20'1'='1", "sql_injection"),
        ("/p?id=1;%20DROP%20TABLE%20users", "sql_injection"),
        ("/p?id=1%20AND%20SLEEP(5)%20AND%201=1", "sql_injection"),
        ("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "xss"),
        ("/c?x=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E", "xss"),
        ("/download?file=../../../../etc/passwd", "path_traversal"),
        ("/static/%2e%2e/%2e%2e/%2e%2e/etc/shadow", "path_traversal"),
    ],
)
def test_signatures_detect(path, category):
    from app.engine import inspect

    hits = inspect(path)
    assert category in hits and hits[category][0] >= 30, hits


@pytest.mark.parametrize(
    "path",
    [
        "/search?q=select+a+product+from+the+list",
        "/blog/how-to-use-or-and-not",
        "/docs/../index.html",
        "/api/v1/items?sort=name&order=asc",
        "/images/script-icons.png",
    ],
)
def test_signatures_ignore_benign(path):
    from app.engine import inspect

    assert all(signal < 30 for signal, _ in inspect(path).values())


# --------------------------------------------------------------------------
# Detection pipeline with synthetic logs
# --------------------------------------------------------------------------
def test_sql_injection_alert_and_suppression(client):
    login(client)
    attack = "/item?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
    items = send_lines(
        client,
        nginx(attack, 500),
        nginx(attack, 500, at=NOW + timedelta(seconds=1)),
        kind="nginx",
    )
    (a,) = [x for x in items if x["rule"] == "sql_injection"]
    assert a["observed"] == 2 and a["confidence"] >= 70
    assert a["detected_at"] and a["status"] == "open"
    assert "UNION SELECT" in a["details"]["signatures"]
    assert "imzası" in a["details"]["explanation"]
    assert a["mitre"][0]["id"] == "T1190" and a["recommendations"]
    assert a["risk_now"]["components"] and 0 <= a["risk_now"]["score"] <= 100
    # A later batch of the same attack is folded into the same alert.
    items = send_lines(
        client, nginx(attack, 500, at=NOW + timedelta(seconds=5)), kind="nginx"
    )
    (b,) = [x for x in items if x["rule"] == "sql_injection"]
    assert b["id"] == a["id"] and b["duplicates"] == 1 and b["observed"] == 3
    assert len([x for x in alerts(client) if x["rule"] == "sql_injection"]) == 1


def test_successful_traversal_is_escalated(client):
    login(client)
    blocked = send_lines(
        client,
        nginx("/f?name=../../../etc/passwd", 403, ip="198.51.100.8"),
        kind="nginx",
    )
    ok = send_lines(
        client,
        nginx("/f?name=../../../etc/passwd", 200, ip="198.51.100.9"),
        kind="nginx",
    )
    score = {x["group_key"]: x for x in ok if x["rule"] == "path_traversal"}
    assert score["198.51.100.9"]["score"] == score["198.51.100.8"]["score"] + 10
    assert "2xx" in score["198.51.100.9"]["details"]["explanation"]
    assert len(blocked) == 1


def test_benign_traffic_raises_nothing(client):
    login(client)
    lines = [
        nginx(f"/products/{i}?page=2", 200, at=NOW + timedelta(seconds=i))
        for i in range(50)
    ]
    assert send_lines(client, *lines, kind="nginx") == []


def test_request_flood_threshold(client):
    login(client)
    lines = [
        nginx("/", 200, at=NOW + timedelta(milliseconds=150 * i)) for i in range(299)
    ]
    assert send_lines(client, *lines, kind="nginx") == []
    items = send_lines(
        client, nginx("/", 200, at=NOW + timedelta(seconds=50)), kind="nginx"
    )
    (a,) = items
    assert (
        a["rule"] == "request_flood" and a["observed"] == 300 and a["threshold"] == 300
    )


def test_configurable_flood_threshold(client):
    login(client)
    config = client.get("/api/rules").json()["config"]
    assert config["request_threshold"] == 300
    assert client.put("/api/rules", json=config | dict(request_threshold=20)).is_success
    lines = [nginx("/", 200, at=NOW + timedelta(seconds=i)) for i in range(20)]
    assert [x["rule"] for x in send_lines(client, *lines, kind="nginx")] == [
        "request_flood"
    ]
    for bad in (
        dict(request_threshold=1),
        dict(allowlist=["not-a-network"]),
        dict(web_weight=81),
    ):
        assert client.put("/api/rules", json=config | bad).status_code == 422


def test_unauthorized_and_probe(client):
    login(client)
    denied = [
        nginx("/admin/panel", 401, at=NOW + timedelta(seconds=i)) for i in range(20)
    ]
    items = send_lines(client, *denied, kind="nginx")
    assert {x["rule"] for x in items} == {"unauthorized_access"}
    probes = [
        nginx(p, 404, ip="203.0.113.50", at=NOW + timedelta(seconds=i))
        for i, p in enumerate(
            ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/server-status"]
        )
    ]
    items = send_lines(client, *probes, kind="nginx")
    probe = next(x for x in items if x["rule"] == "sensitive_path_probe")
    assert probe["observed"] == 5 and probe["group_key"] == "203.0.113.50"


def test_credential_stuffing_requires_distribution(client):
    login(client)
    lines = [
        ssh(f"00:{i:02}", account=f"user{i}", ip=f"192.0.2.{10 + i % 4}")
        for i in range(20)
    ]
    items = send_lines(client, *lines)
    stuffing = [x for x in items if x["rule"] == "credential_stuffing"]
    assert len(stuffing) == 1 and stuffing[0]["observed"] == 20
    assert stuffing[0]["details"]["sources"]


def test_spraying_from_one_ip_is_not_stuffing(client):
    login(client)
    items = send_lines(client, *[ssh(f"00:{i:02}", account=f"u{i}") for i in range(25)])
    assert "credential_stuffing" not in {x["rule"] for x in items}
    assert "password_spraying" in {x["rule"] for x in items}


def test_new_source_login(client):
    login(client)
    base = [ssh(f"0{i}:00", state="Accepted", ip="192.0.2.1") for i in range(3)]
    assert send_lines(client, *base) == []
    assert send_lines(client, ssh("04:00", state="Accepted", ip="192.0.2.1")) == []
    items = send_lines(client, ssh("05:00", state="Accepted", ip="203.0.113.9"))
    (a,) = items
    assert a["rule"] == "new_source_login" and a["dimension"] == "account"
    assert a["details"]["new_source"] == "203.0.113.9" and a["severity"] == "Orta"


def test_allowlist_suppresses_all_detectors(client):
    login(client)
    config = client.get("/api/rules").json()["config"]
    assert client.put(
        "/api/rules", json=config | dict(allowlist=["192.0.2.0/24", "198.51.100.7"])
    ).is_success
    assert send_lines(client, ssh("00:00", 15)) == []
    assert (
        send_lines(client, nginx("/x?id=1'%20UNION%20SELECT%201--", 500), kind="nginx")
        == []
    )


def test_correlation_groups_alerts(client):
    login(client)
    send_lines(client, ssh("01:00", 10), ssh("02:00", state="Accepted"))
    data = client.get("/api/incidents").json()
    assert data["total"] == 1
    inc = data["items"][0]
    assert inc["alert_count"] == 2 and inc["severity"] == "Kritik"
    detail = client.get(f"/api/incidents/{inc['id']}").json()
    assert {a["rule"] for a in detail["alerts"]} == {
        "brute_force",
        "success_after_failures",
    }
    assert any(t["kind"] == "correlation" for t in detail["timeline"])
    assert {t["id"] for t in detail["mitre"]} >= {"T1110.001", "T1078"}
    # A web attack from the same source joins the same incident.
    send_lines(
        client,
        nginx("/q?x=%3Cscript%3Ealert(1)%3C/script%3E", 200, ip="192.0.2.1"),
        kind="nginx",
    )
    assert client.get("/api/incidents").json()["items"][0]["alert_count"] == 3
    child = next(x for x in alerts(client) if x["rule"] == "xss")
    assert child["incident"] == inc["id"]
    # Children cannot be edited directly.
    assert (
        client.patch(f"/api/incidents/{child['id']}", json=dict(note="x")).status_code
        == 409
    )


# --------------------------------------------------------------------------
# Risk scoring
# --------------------------------------------------------------------------
def test_risk_components_and_assets(client):
    login(client)
    (a,) = send_lines(client, ssh("01:00", 10, account="svc-db"))[:1]
    before = a["risk_now"]
    factors = {x["factor"]: x for x in before["components"]}
    assert set(factors) >= {
        "detection",
        "confidence",
        "asset",
        "history",
        "correlation",
        "recency",
    }
    assert all(x["text"] for x in before["components"])
    assert client.post(
        "/api/assets",
        json=dict(kind="account", value="SVC-DB", criticality="critical", label="DB"),
    ).is_success
    assert (
        client.post(
            "/api/assets", json=dict(kind="account", value="svc-db", criticality="low")
        ).status_code
        == 409
    )
    send_lines(client, ssh("01:30", 3, account="svc-db"))
    after = next(x for x in alerts(client) if x["id"] == a["id"])["risk_now"]
    assert {x["factor"]: x["value"] for x in after["components"]}["asset"] == 15
    assert after["score"] >= before["score"] + 10


def test_recency_and_categories():
    from app.risk import category, current

    now = datetime.now(timezone.utc)
    row = dict(risk_score=80, last_seen=now - timedelta(days=10), context=None)
    res = current(row, now)
    assert res["score"] == 70 and res["category"]["key"] == "high"
    assert current(dict(row, last_seen=now - timedelta(days=40)), now)["score"] == 60
    assert current(dict(row, last_seen=now), now)["category"]["label"] == "Kritik"
    assert [category(x)["key"] for x in (0, 24, 25, 49, 50, 74, 75, 100)] == [
        "low",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
        "critical",
    ]


def test_history_raises_risk(client):
    login(client)
    first = send_lines(client, ssh("01:00", 10))[0]
    client.patch(
        f"/api/incidents/{first['id']}", json=dict(status="resolved", note="ok")
    )
    second = next(
        x for x in send_lines(client, ssh("05:00", 10)) if x["id"] != first["id"]
    )
    hist = {x["factor"]: x["value"] for x in second["risk_now"]["components"]}[
        "history"
    ]
    assert hist >= 3


# --------------------------------------------------------------------------
# Incident lifecycle
# --------------------------------------------------------------------------
def test_incident_lifecycle(client):
    login(client)
    make_user(client, "analyst1", "Analyst")
    make_user(client, "viewer1", "Viewer")
    aid = send_lines(client, ssh("01:00", 10))[0]["id"]
    url = f"/api/incidents/{aid}"
    login(client, "viewer1")
    assert client.get(url).is_success
    assert client.patch(url, json=dict(status="investigating")).status_code == 403
    assert (
        client.post(
            "/api/incidents", json=dict(title="x" * 5, severity="Orta")
        ).status_code
        == 403
    )
    login(client, "analyst1")
    assert client.patch(
        url, json=dict(status="investigating", owner="analyst1")
    ).is_success
    assert client.patch(url, json=dict(status="contained")).is_success
    assert client.patch(url, json=dict(status="open")).status_code == 409
    assert client.patch(url, json=dict(status="resolved")).status_code == 422
    assert client.patch(
        url,
        json=dict(
            status="resolved", resolution="Parola sıfırlandı", verdict="true_positive"
        ),
    ).is_success
    assert client.patch(url, json=dict(status="investigating")).status_code == 422
    assert client.patch(
        url, json=dict(status="investigating", note="Yeni kanıt")
    ).is_success
    assert client.patch(
        url, json=dict(severity="Kritik", note="Ayrıcalıklı hesap")
    ).is_success
    assert client.patch(url, json=dict(status="closed", note="Tamam")).is_success
    detail = client.get(url).json()
    inc = detail["incident"]
    assert (
        inc["status"] == "closed"
        and inc["reopened"] == 1
        and inc["severity"] == "Kritik"
    )
    assert (
        inc["resolution"] == "Parola sıfırlandı" and inc["verdict"] == "true_positive"
    )
    kinds = {h["kind"] for h in detail["history"]}
    assert kinds >= {
        "status",
        "owner",
        "resolution",
        "reopened",
        "severity",
        "note",
        "verdict",
    }
    assert detail["transitions"] == ["investigating"]
    login(client)
    audit = client.get("/api/audit").json()
    assert (
        sum(
            x["action"] == "PATCH /api/incidents/{iid}" and x["status"] == 200
            for x in audit
        )
        == 6
    )


def test_status_propagates_to_children(client):
    login(client)
    send_lines(client, ssh("01:00", 10), ssh("02:00", state="Accepted"))
    inc = client.get("/api/incidents").json()["items"][0]
    client.patch(f"/api/incidents/{inc['id']}", json=dict(status="closed", note="test"))
    assert {x["status"] for x in alerts(client)} == {"closed"}
    # Closed incidents no longer absorb new matches.
    send_lines(client, ssh("09:00", 10))
    assert client.get("/api/incidents?status=active").json()["total"] == 1


def test_manual_incident_evidence_and_report(client):
    login(client)
    aid = send_lines(client, ssh("01:00", 10))[0]["id"]
    res = client.post(
        "/api/incidents",
        json=dict(
            title="Şüpheli VPN oturumu",
            severity="Yüksek",
            description="Kullanıcı bildirdi",
            ip="192.0.2.99",
            alerts=[aid],
        ),
    )
    iid = res.json()["id"]
    assert (
        client.post(
            "/api/incidents", json=dict(title="ab", severity="Orta")
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/incidents", json=dict(title="abc", severity="Orta", ip="999.1.1.1")
        ).status_code
        == 422
    )
    url = f"/api/incidents/{iid}"
    detail = client.get(url).json()
    assert (
        detail["incident"]["kind"] == "manual"
        and detail["incident"]["alert_count"] == 2
    )
    raw = detail["evidence"][0]
    assert client.post(
        url + "/evidence", json=dict(label="Firewall kaydı", content="drop 192.0.2.99")
    ).is_success
    eid = client.post(url + "/evidence", json=dict(label="Olay", raw_id=raw)).json()[
        "id"
    ]
    assert (
        client.post(
            url + "/evidence", json=dict(label="Yok", raw_id=999999)
        ).status_code
        == 422
    )
    assert client.delete(f"{url}/evidence/{eid}").is_success
    assert client.delete(f"{url}/evidence/{eid}").status_code == 404
    items = client.get(url).json()["items"]
    assert len(items) == 2 and sum(1 for x in items if x["removed_at"]) == 1
    assert client.get(url + "/report?format=pdf").content.startswith(b"%PDF")
    data = client.get(url + "/report?format=json").json()
    assert data["incident"]["title"] == "Şüpheli VPN oturumu"
    # Manual reports do not appear in the detection alert stream.
    assert all(x["rule"] != "manual_report" for x in alerts(client))


def test_incident_search_and_pagination(client):
    login(client)
    for i in range(7):
        send_lines(
            client, ssh("01:00", 10, ip=f"198.51.100.{i + 1}", account=f"acct{i}")
        )
    page = client.get("/api/incidents", params=dict(size=3, page=3)).json()
    assert page["total"] == 7 and len(page["items"]) == 1
    assert (
        client.get("/api/incidents", params=dict(q="198.51.100.4")).json()["total"] == 1
    )
    assert (
        client.get("/api/incidents", params=dict(severity="Kritik")).json()["total"]
        == 0
    )
    assert client.get("/api/incidents", params=dict(status="bogus")).status_code == 422
    assert client.get("/api/incidents", params=dict(size=101)).status_code == 422
    assert client.get("/api/incidents", params=dict(q="%")).json()["total"] == 0
    csv = client.get("/api/incidents/export?format=csv").text
    assert csv.count("\n") == 8
    assert len(client.get("/api/incidents/export?format=json").json()) == 7


# --------------------------------------------------------------------------
# Threat intelligence
# --------------------------------------------------------------------------
def test_verified_ioc_alerts_heuristic_does_not(client):
    login(client)
    make_user(client, "viewer2", "Viewer")
    assert client.post(
        "/api/intel/iocs",
        json=dict(
            kind="ip",
            value="203.0.113.66",
            confidence=90,
            severity="Kritik",
            source="cert-feed",
        ),
    ).is_success
    assert (
        client.post("/api/intel/iocs", json=dict(kind="ip", value="not-ip")).status_code
        == 422
    )
    assert (
        client.post(
            "/api/intel/iocs",
            json=dict(kind="ip", value="1.1.1.1", source="cybershield-x"),
        ).status_code
        == 422
    )
    items = send_lines(client, nginx("/", 200, ip="203.0.113.66"), kind="nginx")
    (a,) = items
    assert (
        a["rule"] == "ioc_match"
        and a["details"]["intel"] == "verified"
        and a["confidence"] == 90
    )
    ctx = client.get("/api/intel/ip/203.0.113.66").json()
    assert ctx["verified"] and ctx["history"]["events"] == 1
    with m.db.begin() as c:
        from app.schema_v8 import iocs

        c.execute(
            iocs.insert().values(
                kind="ip",
                value="203.0.113.77",
                provenance="heuristic",
                source="cybershield-response",
                confidence=60,
                severity="Orta",
                active=True,
            )
        )
    assert (
        len(send_lines(client, nginx("/", 200, ip="203.0.113.77"), kind="nginx")) == 1
    )
    login(client, "viewer2")
    assert client.get("/api/intel/iocs").json()["total"] == 2
    assert (
        client.post(
            "/api/intel/iocs", json=dict(kind="ip", value="1.2.3.4")
        ).status_code
        == 403
    )
    assert client.get("/api/intel/mitre").json()["mapping"] == "heuristic"
    assert client.get("/api/intel/sources").json()["external"] is False


def test_intel_feed_file(client, tmp_path, monkeypatch):
    from app.intel import load_feed_file

    feed = tmp_path / "bad.txt"
    feed.write_text("# comment\n203.0.113.0/24\n198.51.100.200\nnot-an-ip\n")
    monkeypatch.setenv("INTEL_FILE", str(feed))
    with m.db.begin() as c:
        assert load_feed_file(c) == 2
        assert load_feed_file(c) == 2
    login(client)
    assert client.get("/api/intel/iocs").json()["total"] == 2
    items = send_lines(client, nginx("/", 200, ip="203.0.113.5"), kind="nginx")
    assert items[0]["rule"] == "ioc_match"


# --------------------------------------------------------------------------
# Automated response
# --------------------------------------------------------------------------
def actions(client, **params):
    return client.get("/api/response/actions", params=params).json()


def test_dry_run_is_default(client):
    login(client)
    send_lines(client, ssh("01:00", 15), ssh("02:00", state="Accepted"))
    data = actions(client)
    assert data["dry_run"] is True and data["items"]
    assert {x["status"] for x in data["items"]} == {"simulated"}
    with m.db.connect() as c:
        from app.schema_v8 import iocs, restrictions

        assert c.scalar(sa.select(sa.func.count()).select_from(iocs)) == 0
        assert c.scalar(sa.select(sa.func.count()).select_from(restrictions)) == 0


def test_approval_rollback_and_lockout_protection(client):
    login(client)
    make_user(client, "analyst2", "Analyst")
    settings = client.get("/api/response/settings").json()
    assert client.put(
        "/api/response/settings",
        json=dict(
            dry_run=False,
            protected_networks=settings["protected_networks"] + ["10.0.0.0/8"],
        ),
    ).is_success
    assert (
        client.put(
            "/api/response/settings",
            json=dict(dry_run=False, protected_networks=["bad"]),
        ).status_code
        == 422
    )
    send_lines(
        client,
        ssh("01:00", 15, ip="203.0.113.20"),
        ssh("02:00", state="Accepted", ip="203.0.113.20"),
    )
    data = actions(client)
    by = {x["action"]: x for x in data["items"]}
    assert by["flag_ip"]["status"] == "executed"
    assert by["notify_admins"]["status"] == "executed"
    assert by["restrict_ip"]["status"] == "pending_approval"
    assert by["protect_account"]["status"] == "pending_approval"
    assert data["pending"] == 2
    # Analysts may request but not approve.
    login(client, "analyst2")
    assert (
        client.post(
            f"/api/response/actions/{by['restrict_ip']['id']}/approve"
        ).status_code
        == 403
    )
    manual = client.post(
        "/api/response/actions",
        json=dict(action="restrict_ip", target="10.1.2.3", reason="test"),
    )
    assert manual.is_success
    assert (
        client.post(
            "/api/response/actions",
            json=dict(action="restrict_ip", target="nope", reason="test"),
        ).status_code
        == 422
    )
    login(client)
    approved = client.post(
        f"/api/response/actions/{by['restrict_ip']['id']}/approve"
    ).json()
    assert approved["status"] == "executed"
    assert "203.0.113.20" in client.get("/api/response/blocklist").text
    blocked = client.post(f"/api/response/actions/{manual.json()['id']}/approve")
    assert blocked.status_code == 409 and "Korunan" in blocked.json()["detail"]
    assert (
        client.post(
            f"/api/response/actions/{by['restrict_ip']['id']}/approve"
        ).status_code
        == 409
    )
    assert client.post(
        f"/api/response/actions/{by['restrict_ip']['id']}/rollback"
    ).is_success
    assert "203.0.113.20" not in client.get("/api/response/blocklist").text
    assert (
        client.post(
            f"/api/response/actions/{by['notify_admins']['id']}/rollback"
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/response/actions/{by['protect_account']['id']}/reject",
            json=dict(reason="Hayır"),
        ).json()["status"]
        == "rejected"
    )
    # Heuristic flag added a watchlist risk factor and can be rolled back.
    assert client.get("/api/intel/iocs?provenance=heuristic").json()["total"] == 1
    assert client.post(
        f"/api/response/actions/{by['flag_ip']['id']}/rollback"
    ).is_success
    assert (
        client.get("/api/intel/iocs?provenance=heuristic&active=true").json()["total"]
        == 0
    )
    inc = client.get("/api/incidents").json()["items"][0]["id"]
    assert any(
        t["kind"] == "response"
        for t in client.get(f"/api/incidents/{inc}").json()["timeline"]
    )


def test_restrict_refuses_recent_console_ip(client):
    login(client)
    client.put(
        "/api/response/settings", json=dict(dry_run=False, protected_networks=[])
    )
    console = "testclient"
    with m.db.begin() as c:
        c.execute(
            m.a.update()
            .where(m.a.c.action == "POST /api/login")
            .values(ip="192.0.2.200")
        )
    assert console
    res = client.post(
        "/api/response/actions",
        json=dict(action="restrict_ip", target="192.0.2.200", reason="test"),
    )
    blocked = client.post(f"/api/response/actions/{res.json()['id']}/approve")
    assert blocked.status_code == 409 and "kilitlenme" in blocked.json()["detail"]


def test_policy_edit_requires_admin(client):
    login(client)
    make_user(client, "analyst3", "Analyst")
    pid = client.get("/api/response/policies").json()[0]["id"]
    body = dict(enabled=False, min_severity="Kritik", min_confidence=50, rules=[])
    login(client, "analyst3")
    assert client.put(f"/api/response/policies/{pid}", json=body).status_code == 403
    assert (
        client.put(
            "/api/response/settings", json=dict(dry_run=False, protected_networks=[])
        ).status_code
        == 403
    )
    login(client)
    assert client.put(f"/api/response/policies/{pid}", json=body).is_success
    assert (
        client.put(
            f"/api/response/policies/{pid}", json=body | dict(min_severity="Huge")
        ).status_code
        == 422
    )


# --------------------------------------------------------------------------
# Authorization, validation and observability
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "method,path,body",
    [
        ("get", "/api/metrics", None),
        ("get", "/api/response/blocklist", None),
        ("get", "/api/response/settings", None),
        ("post", "/api/assets", dict(kind="host", value="x", criticality="low")),
        ("post", "/api/intel/reload", None),
        ("post", "/api/batches/x/retry", None),
        ("get", "/api/does-not-exist", None),
    ],
)
def test_admin_only_endpoints(client, method, path, body):
    login(client)
    make_user(client, "ana", "Analyst")
    login(client, "ana")
    res = (
        getattr(client, method)(path, json=body)
        if body
        else getattr(client, method)(path)
    )
    assert res.status_code == 403


def test_viewer_read_endpoints(client):
    login(client)
    make_user(client, "watcher", "Viewer")
    login(client, "watcher")
    for path in [
        "/api/soc/overview",
        "/api/incidents",
        "/api/alerts",
        "/api/response/actions",
        "/api/response/policies",
        "/api/assets",
        "/api/intel/mitre",
        "/api/catalog",
        "/api/health/details",
    ]:
        assert client.get(path).is_success, path


def test_password_may_not_contain_name(client):
    login(client)
    res = client.post(
        "/api/users",
        json=dict(name="kemal", password="kemal-1234567890", role="Viewer"),
    )
    assert res.status_code == 422


def test_health_and_request_ids(client):
    res = client.get("/api/health")
    assert res.status_code == 200 and res.json() == dict(
        status="ok", database=True, cache=True
    )
    assert client.get("/api/health/details").status_code == 401
    with m.db.connect() as c:
        assert (
            c.scalar(
                sa.select(sa.func.count())
                .select_from(m.a)
                .where(m.a.c.action.like("%health%"))
            )
            == 0
        )
    login(client)
    res = client.get("/api/me", headers={"X-Request-ID": "abc12345-trace"})
    assert res.headers["X-Request-ID"] == "abc12345-trace"
    assert (
        len(
            client.get("/api/me", headers={"X-Request-ID": "<bad>"}).headers[
                "X-Request-ID"
            ]
        )
        == 36
    )
    data = client.get("/api/health/details").json()
    assert data["database"]["ok"] and data["queue"]["queued"] == 0
    assert (
        data["requests"]["requests"] >= 1 and data["services"]["worker"]["ok"] is False
    )
    assert "cybershield_up 1" in client.get("/api/metrics").text


def test_health_reports_down(client, monkeypatch):
    class Broken:
        def ping(self):
            raise ConnectionError

    monkeypatch.setattr(m, "cache", Broken())
    assert client.get("/api/health").status_code == 503


def test_worker_heartbeat_and_recovery(client, monkeypatch):
    from app import worker

    login(client)
    calls = []

    def flaky(db):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("db down")
        return False

    monkeypatch.setattr(worker, "process", flaky)
    monkeypatch.setattr(worker.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError):
        worker.main(m.db, once=True)
    worker.main(m.db, once=True)
    svc = client.get("/api/health/details").json()["services"]["worker"]
    assert svc["ok"] and "processed" in svc["detail"]


def test_container_healthcheck_reads_heartbeats(client):
    from app import healthcheck
    from app.observability import heartbeat

    assert not healthcheck.fresh(m.db, "worker", 60)
    heartbeat(m.db, "worker", {})
    assert healthcheck.fresh(m.db, "worker", 60)
    assert not healthcheck.fresh(m.db, "insights", 60)
    heartbeat(m.db, "worker", {"stopped": True})
    assert not healthcheck.fresh(m.db, "worker", 60)


def test_idempotent_ingest(client):
    login(client)
    h = {"Idempotency-Key": "batch-0001-abc"}
    first = client.post(
        "/api/ingest?kind=json",
        content='{"timestamp":"2026-01-01","action":"a"}',
        headers=h,
    ).json()
    again = client.post(
        "/api/ingest?kind=json",
        content='{"timestamp":"2026-01-01","action":"a"}',
        headers=h,
    ).json()
    assert again["id"] == first["id"] and again["duplicate"] is True
    assert (
        client.post(
            "/api/ingest?kind=json", content="{}", headers={"Idempotency-Key": "x"}
        ).status_code
        == 422
    )
    with m.db.connect() as c:
        from app.schema_v3 import b

        assert c.scalar(sa.select(sa.func.count()).select_from(b)) == 1


def test_batch_processing_latency_recorded(client):
    login(client)
    send_lines(client, ssh("01:00"))
    with m.db.connect() as c:
        from app.schema_v8 import batches

        assert c.scalar(sa.select(batches.c.processed)) is not None


# --------------------------------------------------------------------------
# SOC overview, exports and reports
# --------------------------------------------------------------------------
def test_soc_overview_uses_real_data(client):
    login(client)
    empty = client.get("/api/soc/overview?range=24h").json()
    assert empty["counters"]["events"] == 0 and empty["counters"]["alerts"] == 0
    stamp = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    lines = [
        ssh("00:00", 10).replace("2026-12-17T12:00:00Z", stamp),
        ssh("00:00", state="Accepted").replace("2026-12-17T12:00:00Z", stamp),
    ]
    send_lines(client, *lines)
    data = client.get("/api/soc/overview?range=24h").json()
    c = data["counters"]
    assert c["events"] == 2 and c["failed_logins"] == 10 and c["successful_logins"] == 1
    assert c["alerts"] == 2 and c["critical_open"] == 1 and c["active_incidents"] == 1
    assert sum(x["failures"] for x in data["trend"]) == 1
    assert sum(x["n"] for x in data["trend"]) == 2
    assert data["severity"]["Kritik"] == 1
    assert {x["rule"] for x in data["detection"]} == {
        "brute_force",
        "success_after_failures",
    }
    assert data["targets"]["accounts"][0]["name"] == "ada"
    assert data["feed"][0]["action"] == "login" and data["recent"][0]["title"]
    assert data["pipeline"]["batches"] == 1
    for r in ("1h", "7d", "30d"):
        assert client.get(f"/api/soc/overview?range={r}").is_success
    assert client.get("/api/soc/overview?range=2y").status_code == 422


def test_alert_export_and_summary_reports(client):
    login(client)
    send_lines(client, ssh("01:00", 10))
    csv = client.get("/api/alerts/export?format=csv").text
    assert "brute_force" in csv and csv.count("\n") == 2
    client.post("/api/incidents", json=dict(title="=HYPERLINK(1)", severity="Orta"))
    assert "'=HYPERLINK(1)" in client.get("/api/incidents/export?format=csv").text
    assert (
        client.get("/api/alerts/export?format=json").json()[0]["rule"] == "brute_force"
    )
    base = "/api/reports/summary?start=2026-12-17&end=2026-12-17"
    data = client.get(base).json()
    assert data["totals"]["alerts"] == 1 and data["rules"][0]["rule"] == "brute_force"
    assert "1 alarm" in data["executive"]
    for kind in ("executive", "threats", "risk", "activity"):
        assert client.get(f"{base}&format=pdf&kind={kind}").content.startswith(b"%PDF")
        assert client.get(f"{base}&format=csv&kind={kind}").status_code == 200
    assert (
        client.get("/api/reports/summary?start=2026-12-18&end=2026-12-17").status_code
        == 422
    )
    assert (
        client.get("/api/reports/summary?start=2024-01-01&end=2026-12-17").status_code
        == 422
    )
    empty = client.get("/api/reports/summary?start=2020-01-01&end=2020-01-02").json()
    assert empty["totals"]["alerts"] == 0


def test_alert_filters(client):
    login(client)
    send_lines(client, ssh("01:00", 10), ssh("02:00", state="Accepted"))
    assert {x["rule"] for x in alerts(client, severity="Kritik")} == {
        "success_after_failures"
    }
    assert len(alerts(client, rule="brute_force")) == 1
    assert len(alerts(client, q="192.0.2")) == 2
    assert alerts(client, min_risk=101) == {
        "detail": "Geçersiz alan veya parola uzunluğu"
    }
    assert len(alerts(client, size=1)) == 1


def test_anomaly_alert_from_insights(client):
    from app.insights import analyze

    login(client)
    lines = [
        (datetime(2026, 12, 1) + timedelta(hours=h)).isoformat()
        + "Z "
        + ssh("00:00", state="Accepted", ip=f"192.0.2.{ip}").split(" ", 1)[1]
        for h in range(72)
        for ip in (1, 2)
    ]
    lines.extend([lines[-1]] * 30)
    send_lines(client, *lines)
    while analyze(m.db):
        pass
    found = [x for x in alerts(client) if x["rule"] == "behavioral_anomaly"]
    assert len(found) == 1 and found[0]["observed"] >= 20
    assert found[0]["details"]["intel"] == "heuristic"


def test_json_kind_web_detection(client):
    login(client)
    line = json.dumps(
        dict(
            timestamp="2026-12-17T12:00:00Z",
            action="GET",
            src_ip="198.51.100.50",
            url="/api/x",
            query="id=1' OR '1'='1",
            status=500,
        )
    )
    items = send_lines(client, line, kind="json")
    assert [x["rule"] for x in items] == ["sql_injection"]


def test_new_source_ignores_same_network(client):
    login(client)
    send_lines(
        client, *[ssh(f"0{i}:00", state="Accepted", ip="192.0.2.1") for i in range(3)]
    )
    assert send_lines(client, ssh("05:00", state="Accepted", ip="192.0.2.200")) == []


def test_stuffing_campaign_absorbs_spraying(client):
    login(client)
    lines = [
        ssh(f"00:{i:02}", account=f"user{i}", ip=f"192.0.2.{10 + i % 4}")
        for i in range(20)
    ]
    items = send_lines(client, *lines)
    assert {x["rule"] for x in items} == {"password_spraying", "credential_stuffing"}
    data = client.get("/api/incidents").json()
    assert data["total"] == 1 and data["items"][0]["alert_count"] == len(items)


def test_new_source_boundary_ties_and_late_logins(client):
    login(client)
    # A login one second outside the window must not hide the new subnet.
    expired = ssh("00:00", state="Accepted", ip="203.0.113.5").replace(
        "2026-12-17T12:00:00", "2026-11-17T11:59:59"
    )
    boundary = ssh("00:00", state="Accepted").replace("12-17", "11-17")
    prior = ssh("00:00", state="Accepted")
    target = ssh("00:00", state="Accepted", ip="203.0.113.7")
    items = send_lines(client, prior, expired, boundary, prior, target, target)
    (alert,) = items
    assert alert["rule"] == "new_source_login"
    assert alert["details"]["known_sources"] == ["192.0.2.1"]
    assert alert["details"]["new_source"] == "203.0.113.7"
    assert not alert.get("duplicates")

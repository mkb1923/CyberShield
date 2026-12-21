"""Correlation V4, suppressions and rule quality, with deterministic
synthetic events (RFC 5737 addresses)."""

# ruff: noqa: F811
from fastapi.testclient import TestClient

from tests.test_access import client, headers, login, m, pw  # noqa: F401
from tests.test_v9 import ingest


def enable(cl, **extra):
    cfg = cl.get("/api/correlations/config").json()
    assert cfg["enabled"] == []  # off until configured
    body = dict(cfg["defaults"], **extra)
    assert cl.put("/api/correlations/config", json=body).status_code == 200


def fails(n, ip="192.0.2.66", account="mallory", minute="07:00"):
    return [
        f"2026-12-17T{minute}:{i:02d}Z web01 sshd: Failed password for {account} from {ip} port 22"
        for i in range(n)
    ]


def alerts(cl):
    return cl.get("/api/alerts").json()


def test_multi_stage_chain_with_ordered_evidence(client):
    login(client)
    enable(client)
    lines = fails(12) + [
        "2026-12-17T07:05:00Z web01 sshd: Accepted password for mallory from 192.0.2.66 port 22",
        "2026-12-17T07:10:00Z web01 sudo: mallory : TTY=pts/0 ; PWD=/ ; USER=root ; "
        "COMMAND=/usr/sbin/usermod -aG sudo mallory",
    ]
    ingest(client, "linux", "\n".join(lines))
    found = {
        a["group_key"]: a
        for a in alerts(client)
        if a["rule"] == "corr_multi_stage_auth"
    }
    # The sudo line names no account, so the three-stage chain is on the host;
    # the account shows the two authentication stages. The source IP's chain
    # has exactly the account's events, so it is deduplicated.
    assert found["mallory"]["observed"] == 2 and "192.0.2.66" not in found
    chain = [found["web01"]]
    ev = chain[0]["details"]["evidence"]
    rules = [x["rule"] for x in ev]
    assert rules.index("brute_force") < rules.index("success_after_failures")
    assert "privilege_change" in rules and chain[0]["observed"] == 3
    assert chain[0]["details"]["basis"] == "correlation"
    # Re-processing the same data does not open a second correlation alert.
    ingest(client, "linux", "\n".join(lines[:1]))
    assert len([a for a in alerts(client) if a["rule"] == "corr_multi_stage_auth"]) == 2


def test_cross_source_and_multi_account(client):
    login(client)
    enable(client, accounts_threshold=3)
    ingest(
        client,
        "linux",
        "\n".join(
            fails(4, account="a1")
            + fails(4, account="a2", minute="07:01")
            + fails(4, account="a3", minute="07:02")
        ),
    )
    web = (
        '192.0.2.66 - - [17/Dec/2026:07:20:00 +0000] "GET /item?id=1%27%20OR%20%271%27=%271 '
        'HTTP/1.1" 200 12 "-" "curl/8"'
    )
    ingest(client, "nginx", web)
    found = {(a["rule"], a["group_key"]) for a in alerts(client)}
    assert ("corr_cross_source", "192.0.2.66") in found
    assert ("corr_multi_account_source", "192.0.2.66") in found
    cross = next(a for a in alerts(client) if a["rule"] == "corr_cross_source")
    assert cross["details"]["sources"] == ["linux", "nginx"]
    multi = next(a for a in alerts(client) if a["rule"] == "corr_multi_account_source")
    assert multi["details"]["accounts"] == ["a1", "a2", "a3"]


def test_baseline_shift_needs_history(client):
    login(client)
    enable(client, baseline_min=30, baseline_factor=4.0)
    history = [
        f"2026-12-0{d}T10:{i:02d}:00Z web01 sshd: Accepted password for svc from 198.51.100.5 port 22"
        for d in range(1, 9)
        for i in range(5)
    ]
    ingest(client, "linux", "\n".join(history))
    assert not [a for a in alerts(client) if a["rule"] == "corr_baseline_shift"]
    burst = [
        f"2026-12-09T11:{i // 60:02d}:{i % 60:02d}Z web01 sshd: Accepted password for svc "
        "from 198.51.100.5 port 22"
        for i in range(40)
    ]
    ingest(client, "linux", "\n".join(burst))
    shift = [a for a in alerts(client) if a["rule"] == "corr_baseline_shift"]
    assert len(shift) == 1 and shift[0]["details"]["today"] == 40
    assert shift[0]["details"]["median"] == 5


def test_suppression_stops_matches_and_is_counted(client):
    login(client)
    ingest(client, "linux", "\n".join(fails(12, ip="192.0.2.77", account="x")))
    brute = next(a for a in alerts(client) if a["rule"] == "brute_force")
    v = TestClient(m.app, headers=headers)
    client.post("/api/users", json=dict(name="viv", password=pw, role="Viewer"))
    login(v, "viv")
    body = dict(days=7, reason="Yetkili tarama testi")
    assert v.post(f"/api/alerts/{brute['id']}/suppress", json=body).status_code == 403
    assert (
        client.post(
            f"/api/alerts/{brute['id']}/suppress", json=dict(days=7, reason="x")
        ).status_code
        == 422
    )
    assert (
        client.post(f"/api/alerts/{brute['id']}/suppress", json=body).status_code == 200
    )
    ingest(
        client,
        "linux",
        "\n".join(fails(12, ip="192.0.2.77", account="x", minute="08:00")),
    )
    after = next(a for a in alerts(client) if a["id"] == brute["id"])
    assert after["observed"] == brute["observed"]
    sup = client.get("/api/suppressions").json()
    assert sup[0]["hits"] >= 1 and sup[0]["active"]
    q = client.get("/api/rules/quality").json()
    row = next(x for x in q["items"] if x["rule"] == "brute_force")
    assert row["suppressed"] >= 1 and "doğrulanmış gerçek değildir" in q["qualifier"]
    assert client.delete(f"/api/suppressions/{sup[0]['id']}").status_code == 200
    assert not client.get("/api/suppressions").json()[0]["active"]


def test_quality_reports_analyst_feedback_with_sample_warning(client):
    login(client)
    ingest(client, "linux", "\n".join(fails(12, ip="192.0.2.78", account="y")))
    brute = next(a for a in alerts(client) if a["rule"] == "brute_force")
    r = client.patch(
        f"/api/incidents/{brute['id']}",
        json=dict(status="closed", verdict="false_positive", note="Test taraması"),
    )
    assert r.status_code == 200, r.text
    row = next(
        x
        for x in client.get("/api/rules/quality").json()["items"]
        if x["rule"] == "brute_force"
    )
    assert row["triggers"] == 1 and row["false_positive_reports"] == 1
    assert row["reviewed"] == 1 and row["incidents"] == 1
    assert row["analyst_precision"] == 0.0 and row["sample_note"]

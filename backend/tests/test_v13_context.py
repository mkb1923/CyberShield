"""V13 contextual scoring, long-window authentication signals and VPN logins.

Synthetic events only: RFC 5737 / RFC 1918 addresses and example accounts.
"""

# ruff: noqa: F811
from tests.test_access import client, login  # noqa: F401
from tests.test_v9 import ingest
from tests.test_v10_correlation import alerts, enable
from app.auth_context import network


def ssh(t, ok, account, ip, host="srv1"):
    word = "Accepted" if ok else "Failed"
    return f"{t} {host} sshd: {word} password for {account} from {ip} port 22"


def history(account, ip, host="srv1"):
    return [
        ssh(f"2026-12-{d:02d}T09:00:00Z", True, account, ip, host) for d in (2, 4, 6, 8)
    ]


def cadence(account, ip, n=14, minute=5, host="srv1"):
    return [
        ssh(
            f"2026-12-10T{8 + (i * minute) // 60:02d}:{(i * minute) % 60:02d}:00Z",
            False,
            account,
            ip,
            host,
        )
        for i in range(n)
    ]


def by_rule(cl, rule):
    return [a for a in alerts(cl) if a["rule"] == rule]


def test_familiarity_unit():
    assert network("10.0.0.7") == "10.0.0.7"  # private: exact address only
    assert network("198.51.100.7") == "198.51.100.0/24"
    assert network("2001:db8::1") == "2001:db8::/64"


def test_expired_service_credential_is_downgraded_with_reasons(client):
    login(client)
    enable(client, enabled=["auth_pressure"])
    ingest(client, "linux", "\n".join(history("svc_backup", "10.20.0.5")))
    ingest(client, "linux", "\n".join(cadence("svc_backup", "10.20.0.5")))
    found = by_rule(client, "auth_pressure")
    assert found, "the rule still matches; context changes severity only"
    for a in found:
        assert a["severity"] == "Düşük"
        factors = {f["factor"] for f in a["details"]["context"]}
        assert "familiar_sources" in factors
        assert all(f["reason"] for f in a["details"]["context"])


def test_same_pattern_from_unfamiliar_source_stays_actionable(client):
    login(client)
    enable(client, enabled=["auth_pressure"])
    ingest(client, "linux", "\n".join(history("svc_backup", "10.20.0.5")))
    ingest(client, "linux", "\n".join(cadence("svc_backup", "203.0.113.9")))
    found = by_rule(client, "auth_pressure")
    assert found and all(a["severity"] != "Düşük" for a in found)


def test_private_neighbour_is_not_familiar(client):
    login(client)
    enable(client, enabled=["auth_pressure"])
    ingest(client, "linux", "\n".join(history("svc_backup", "10.20.0.5")))
    ingest(client, "linux", "\n".join(cadence("svc_backup", "10.20.0.66")))
    assert any(a["severity"] != "Düşük" for a in by_rule(client, "auth_pressure"))


def test_context_scoring_can_be_disabled(client):
    login(client)
    config = client.get("/api/rules").json()["config"]
    assert config["context_scoring"] == 1
    res = client.put("/api/rules", json=dict(config, context_scoring=0))
    assert res.status_code == 200, res.text
    enable(client, enabled=["auth_pressure"])
    ingest(client, "linux", "\n".join(history("svc_backup", "10.20.0.5")))
    ingest(client, "linux", "\n".join(cadence("svc_backup", "10.20.0.5")))
    found = by_rule(client, "auth_pressure")
    assert found and all("context" not in a["details"] for a in found)


def test_low_and_slow_long_window(client):
    login(client)
    enable(client, enabled=["auth_pressure"])
    ingest(client, "linux", "\n".join(history("dana", "10.20.0.8")))
    # Ten failures 40 minutes apart: below every short-window threshold.
    lines = [
        ssh(
            f"2026-12-11T{(i * 40) // 60:02d}:{(i * 40) % 60:02d}:00Z",
            False,
            "dana",
            "198.51.100.23",
        )
        for i in range(10)
    ]
    ingest(client, "linux", "\n".join(lines))
    found = by_rule(client, "auth_pressure")
    assert [a["details"]["reason"] for a in found] == ["low_and_slow"]
    assert found[0]["severity"] in ("Orta", "Yüksek", "Kritik")
    assert found[0]["observed"] == 10


def test_slow_spray_counts_unfamiliar_accounts_only(client):
    login(client)
    enable(client, enabled=["auth_pressure"])
    ingest(client, "linux", "\n".join(history("erin", "198.51.100.40")))
    lines = [
        ssh(
            f"2026-12-12T{i // 2:02d}:{(i % 2) * 30:02d}:00Z",
            False,
            f"user{i}",
            "198.51.100.40",
        )
        for i in range(8)
    ]
    ingest(client, "linux", "\n".join(lines))
    spray = [a for a in by_rule(client, "auth_pressure") if a["dimension"] == "src_ip"]
    assert spray and spray[0]["details"]["reason"] == "slow_spray"
    assert spray[0]["details"]["distinct_accounts"] == 8


def test_vpn_failures_then_success_are_authentication(client):
    login(client)
    lines = [
        f"2026-12-13T02:00:{i:02d}Z vpn01 openvpn[812]: 203.0.113.50:4100{i % 10} AUTH_FAILED user 'frank'"
        for i in range(12)
    ] + [
        "2026-12-13T02:01:00Z vpn01 openvpn[812]: 203.0.113.50:41999 user 'frank' authenticated, Peer Connection Initiated"
    ]
    ingest(client, "vpn", "\n".join(lines))
    rules = {a["rule"] for a in alerts(client)}
    assert {"brute_force", "success_after_failures"} <= rules

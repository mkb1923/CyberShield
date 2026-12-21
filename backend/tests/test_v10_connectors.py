"""V10 connectors: every synthetic sample in samples/connectors parses into the
common event shape, timestamps and clock skew are validated, per-batch error
reports work and signed ingestion rejects replays."""

# ruff: noqa: F811
import time
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
import sqlalchemy as sa

from tests.test_access import client, login, m  # noqa: F401

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "connectors"
EXPECTED = {
    # kind: (events, failures, first event's (src_ip, account, action))
    "auditd": (5, 2, ("198.51.100.23", "alice", "login")),
    "firewall": (4, 3, ("203.0.113.50", None, "fw_deny")),
    "vpn": (3, 2, ("203.0.113.77", "carol", "vpn_login")),
    "cloudtrail": (4, 2, ("203.0.113.90", "erin", "login")),
    "gcp_audit": (
        2,
        1,
        (
            "198.51.100.120",
            "frank@example.com",
            "google.iam.admin.v1.CreateServiceAccountKey",
        ),
    ),
    "app_auth": (3, 2, ("203.0.113.140", "grace", "login")),
    "apache": (3, 2, ("192.0.2.33", None, "GET")),
}


def sample(kind):
    from app.connectors import CONNECTORS

    return (SAMPLES / CONNECTORS[kind]["sample"]).read_text().splitlines()


@pytest.mark.parametrize("kind", sorted(EXPECTED))
def test_connector_sample_normalizes(kind):
    from app.parsers import parse

    count, failures, first = EXPECTED[kind]
    ref = datetime(2025, 12, 20, tzinfo=timezone.utc)
    events = [parse(kind, x, ZoneInfo("UTC"), ref) for x in sample(kind)]
    assert len(events) == count
    assert sum(e["outcome"] == "failure" for e in events) == failures
    assert (events[0]["src_ip"], events[0]["account"], events[0]["action"]) == first
    for e in events:
        assert e["occurred_at"].tzinfo is not None
        assert set(e) == {
            "occurred_at",
            "src_ip",
            "account",
            "host",
            "action",
            "outcome",
            "attributes",
        }


def test_samples_use_documentation_addresses_only():
    from ipaddress import ip_address, ip_network
    import re

    docs = [
        ip_network(x)
        for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    ]
    for f in SAMPLES.glob("*.*"):
        for raw in re.findall(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b|2001:db8:[0-9a-f:]*", f.read_text()
        ):
            assert any(ip_address(raw) in n for n in docs), (f.name, raw)


def test_malformed_connector_lines_are_rejected():
    from app.parsers import parse

    ref = datetime.now(timezone.utc)
    for kind, line in (
        ("auditd", "type=USER_LOGIN garbage"),
        ("firewall", "2025-12-20T09:00:01Z fw01 kernel: hello"),
        ("cloudtrail", '{"eventName": "x"}'),
        ("app_auth", "[1, 2]"),
        ("app_auth", '{"time": "2025-12-20T09:00:00Z", "user": "' + "x" * 600 + '"}'),
        ("vpn", "not a vpn line"),
    ):
        with pytest.raises((ValueError, TypeError, AttributeError, KeyError)):
            parse(kind, line, ZoneInfo("UTC"), ref)


def test_clock_skew_and_epoch_limits():
    from app.connectors import TimeRejected, check_time

    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    check_time(dict(occurred_at=now + timedelta(seconds=299)), now)
    check_time(dict(occurred_at=now - timedelta(days=3650)), now)  # late data is fine
    with pytest.raises(TimeRejected):
        check_time(dict(occurred_at=now + timedelta(seconds=301)), now)
    with pytest.raises(TimeRejected):
        check_time(dict(occurred_at=datetime(1999, 12, 31, tzinfo=timezone.utc)), now)


def test_ingest_connector_kind_end_to_end_with_error_report(client):
    from app import worker
    from app.schema_v3 import e

    login(client)
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    lines = sample("vpn") + [
        "garbage line",
        f"{future} vpn01 openvpn[1]: 203.0.113.9:1 AUTH_FAILED user 'zed'",
    ]
    r = client.post("/api/ingest?kind=vpn", content="\n".join(lines))
    assert r.status_code == 202, r.text
    bid = r.json()["id"]
    assert worker.process(m.db)
    with m.db.connect() as c:
        stored = c.execute(sa.select(e.c.account, e.c.action)).all()
    assert sorted(x.account for x in stored) == ["carol", "carol", "dave"]
    report = client.get(f"/api/batches/{bid}/errors").json()
    assert report["total"] == 5 and report["errors"] == 2
    assert [x["line"] for x in report["lines"]] == [4, 5]
    assert "saat kayması" in report["lines"][1]["error"]
    # The report names lines and reasons, never the rejected content.
    assert "zed" not in str(report) and "garbage" not in str(report)
    assert (
        client.get("/api/batches/00000000000000000000000000000000/errors").status_code
        == 404
    )


def test_connector_catalog_lists_formats_and_limits(client):
    login(client)
    body = client.get("/api/connectors").json()
    kinds = {x["kind"] for x in body["items"]}
    assert {"linux", "windows", "auditd", "cloudtrail", "apache"} <= kinds
    assert body["limits"]["max_skew_seconds"] == 300
    for item in body["items"]:
        if not item["builtin"]:
            assert (SAMPLES.parent.parent / item["sample"]).is_file()
    assert client.post("/api/ingest?kind=powershell", content="x").status_code == 422


def test_signed_ingestion_rejects_tampering_and_replay(client):
    from app.connectors import signature

    login(client)
    token = client.post("/api/keys?kind=app_auth").json()["token"]
    client.cookies.clear()
    digest = sha256(token.encode()).hexdigest()
    body = "\n".join(sample("app_auth")).encode()
    auth = {"authorization": "Bearer " + token}

    def send(stamp, sig, data=body):
        return client.post(
            "/api/ingest?kind=app_auth",
            content=data,
            headers={**auth, "x-cs-timestamp": str(stamp), "x-cs-signature": sig},
        )

    now = int(time.time())
    good = signature(digest, now, body)
    assert send(now, good).status_code == 202
    assert send(now, good).status_code == 409  # replay
    assert send(now, signature(digest, now, body), body + b"\n").status_code == 401
    old = now - 301
    assert send(old, signature(digest, old, body)).status_code == 401
    assert send(now, signature("0" * 64, now, body)).status_code == 401
    assert send("abc", good).status_code == 401
    # Unsigned key requests still work unless CS_REQUIRE_SIGNATURE=1.
    r = client.post("/api/ingest?kind=app_auth", content=body, headers=auth)
    assert r.status_code == 202


def test_builtin_kinds_keep_v9_time_behaviour(monkeypatch):
    from app import connectors

    assert connectors.time_checked("vpn") and not connectors.time_checked("json")
    monkeypatch.setattr(connectors, "STRICT_TIME", True)
    assert connectors.time_checked("json")

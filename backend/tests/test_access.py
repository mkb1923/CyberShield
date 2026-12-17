import os
import secrets
import pytest
import fakeredis
from fastapi.testclient import TestClient
import sqlalchemy as sa

os.environ["TEST_DB"] = "sqlite://"
from app import main as m
from app.schema_v1 import meta

headers = {"Origin": m.origin, "X-CSRF": "1"}
pw = secrets.token_hex(14)


@pytest.fixture
def client(tmp_path, monkeypatch):
    db = sa.create_engine("sqlite:///" + str(tmp_path / "test.db"))
    monkeypatch.setattr(m, "db", db)
    monkeypatch.setattr(m, "cache", fakeredis.FakeRedis())
    from app.schema_v3 import meta as logs_meta

    with db.connect() as c:
        c.exec_driver_sql("PRAGMA foreign_keys=ON")
    m.factors.metadata.create_all(db)
    meta.create_all(db)
    logs_meta.create_all(db)
    from app.schema_v4 import install

    with db.begin() as c:
        install(c)
        from app.schema_v5 import install as install5

        install5(c)
        from app.insights import meta as im

        im.create_all(c)
    with db.begin() as c:
        c.execute(m.settings.insert().values(id=1, retention_days=90))
        m.add_user(c, m.Create(name="root", password=pw, role="Admin"))
    with TestClient(m.app, headers=headers) as cl:
        yield cl
    db.dispose()


def login(cl, name="root", password=pw):
    return cl.post("/api/login", json=dict(name=name, password=password))


def test_session(client):
    assert client.get("/api/me").status_code == 401
    assert login(client, password=pw + "bad").status_code == 401
    res = login(client)
    assert "HttpOnly" in res.headers["set-cookie"]
    assert client.get("/api/me").json()["role"] == "Admin"
    assert (
        client.post(
            "/api/logout", headers={"Origin": "https://invalid.test"}
        ).status_code
        == 403
    )
    assert client.post("/api/logout").is_success
    assert client.get("/api/me").status_code == 401
    login(client)
    with m.db.begin() as c:
        c.execute(m.s.update().values(expires=1))
    assert client.get("/api/me").status_code == 401


@pytest.mark.parametrize("role", ["Viewer", "Analyst"])
def test_management(client, role):
    admin = login(client).json()
    assert (
        client.patch(
            "/api/users/" + admin["id"], json=dict(active=False, role="Admin")
        ).status_code
        == 409
    )
    payload = dict(name="guest", role=role, password=pw)
    assert client.post("/api/users", json=payload).is_success
    assert client.post("/api/users", json=payload).status_code == 409
    guest = client.get("/api/users").json()[0]
    url = "/api/users/" + guest["id"]
    with TestClient(m.app, headers=headers) as other:
        assert login(other, "guest").is_success
        assert other.get("/api/alerts").status_code == 200
        assert other.put("/api/rules", json={}).status_code == 403
        for path in ["users", "settings", "audit", "rules"]:
            assert other.get("/api/" + path).status_code == 403
        assert other.patch(url, json=dict(role="Admin", active=True)).status_code == 403
        assert client.patch(
            url, json=dict(role="Analyst", active=True, password=pw + "2")
        ).is_success
        assert other.get("/api/me").status_code == 401
        assert login(other, "guest").status_code == 401
        assert login(other, "guest", pw + "2").json()["role"] == "Analyst"
        assert client.patch(url, json=dict(role="Analyst", active=False)).is_success
        assert login(other, "guest", pw + "2").status_code == 401
    logs = client.get("/api/audit").json()
    assert any(x["actor"] == "guest" and x["status"] == 403 for x in logs)
    assert any(
        x["action"] == "PATCH /api/users/{uid}" and x["status"] == 403 for x in logs
    )
    assert pw not in str(logs)
    assert client.delete("/api/audit").status_code == 405
    with m.db.connect() as c:
        assert c.scalar(sa.select(m.u.c.password_hash)).startswith("$argon2id$")


def test_config(client):
    login(client)
    assert client.get("/api/settings").json()["retention_days"] == 90
    for n in (0, -1, 3651, "1"):
        assert (
            client.put("/api/settings", json={"retention_days": n}).status_code == 422
        )
    assert client.put("/api/settings", json={"retention_days": 30}).is_success
    assert client.get("/api/settings").json()["retention_days"] == 30
    res = client.post(
        "/api/users", json=dict(name="<script>", password=pw, role="Admin")
    )
    assert res.status_code == 422 and pw not in res.text


def test_limit(client):
    for _ in range(10):
        assert login(client, password="short").status_code == 422
    assert login(client).status_code == 429


def audit_rows(status):
    with m.db.connect() as c:
        return c.execute(sa.select(m.a).where(m.a.c.status == status)).all()


def test_anonymous_summary_and_failures(client):
    for path in ["me", "users", "settings"] * 3:
        assert client.get("/api/" + path).status_code == 401
    assert len(audit_rows(401)) == 1
    for _ in range(2):
        assert login(client, password=pw + "bad").status_code == 401
    assert sorted(row.target for row in audit_rows(401)) == ["", "root", "root"]


def test_limit_summary(client):
    for ip in ["192.0.2.1", "192.0.2.2"]:
        m.cache.set("api:" + ip, 240, ex=60)
        for _ in range(5):
            assert client.get("/api/me", headers={"X-Real-IP": ip}).status_code == 429
        assert 0 < m.cache.ttl("audit:429:" + ip) <= 60
    assert len(audit_rows(429)) == 2
    m.cache.expire("audit:429:" + ip, 0)
    assert client.get("/api/me", headers={"X-Real-IP": ip}).status_code == 429
    assert len(audit_rows(429)) == 3


def test_account_window(client):
    for i in range(10):
        client.headers["X-Real-IP"] = f"192.0.2.{i + 1}"
        assert login(client, "ROOT" if i % 2 else "root", pw + "bad").status_code == 401
    assert len(audit_rows(401)) == 10
    key = "account:root"
    assert 0 < m.cache.ttl(key) <= 60
    m.cache.expire(key, 12)
    assert login(client).status_code == 429
    assert 0 < m.cache.ttl(key) <= 12
    assert login(client, "other").status_code == 401
    m.cache.expire(key, 0)
    assert login(client).is_success


def test_poll_does_not_extend_session(client, monkeypatch):
    start = m.now()
    monkeypatch.setattr(m, "now", lambda: start + elapsed)
    elapsed = 0
    assert login(client).is_success
    for elapsed in range(60, 900, 60):
        assert client.get("/api/me").is_success
    assert client.post("/api/activity", headers={"X-CSRF": "0"}).status_code == 403
    elapsed = 900
    assert client.post("/api/activity").status_code == 401
    assert client.get("/api/me").status_code == 401


def test_activity_and_absolute_expiry(client, monkeypatch):
    start = m.now()
    elapsed = 0
    monkeypatch.setattr(m, "now", lambda: start + elapsed)
    with m.db.begin() as c:
        c.execute(m.u.update().values(role="Viewer"))
    res = login(client)
    assert "Max-Age=28800" in res.headers["set-cookie"]
    for elapsed in range(800, 28800, 800):
        assert client.post("/api/activity").is_success
    elapsed = 28799
    assert client.post("/api/activity").is_success
    elapsed = 28800
    assert client.get("/api/me").status_code == 401
    assert client.post("/api/activity").status_code == 401


def test_edit_heading():
    from pathlib import Path

    source = (Path(__file__).resolve().parents[2] / "frontend/src/main.tsx").read_text(
        encoding="utf8"
    )
    assert 'edit ? "Hesabı düzenle" : "Yeni kullanıcı"' in source


def test_anonymous_forbidden(client):
    for ip in ["192.0.2.1", "192.0.2.2"]:
        for _ in range(3):
            assert (
                client.post(
                    "/api/activity", headers={"Origin": "bad", "X-Real-IP": ip}
                ).status_code
                == 403
            )
        assert 0 < m.cache.ttl("audit:403:" + ip) <= 60
    assert len(audit_rows(403)) == 2
    m.cache.expire("audit:403:" + ip, 0)
    client.post("/api/login", headers={"Origin": "bad", "X-Real-IP": ip})
    assert len(audit_rows(403)) == 3


def test_quiet_success(client):
    assert client.post("/api/activity").status_code == 401
    assert client.get("/api/me").status_code == 401
    assert len(audit_rows(401)) == 1
    login(client)
    for _ in range(2):
        assert client.get("/api/me").is_success
        assert client.post("/api/activity").is_success
        assert (
            client.post("/api/activity", headers={"Origin": "bad"}).status_code == 403
        )
    assert len(audit_rows(200)) == 1
    assert len(audit_rows(403)) == 2


@pytest.mark.parametrize(
    "kind,line,stamp",
    [
        (
            "linux",
            "2025-12-31T23:30:00.123+03:00 srv sshd: Failed password for ada from 192.0.2.1",
            "2025-12-31T20:30",
        ),
        (
            "windows",
            '{"Id":4625,"MachineName":"srv","TimeCreated":"/Date(1767236400000)/","TargetUserName":"ada","IpAddress":"192.0.2.1"}',
            "2026-01-01T03:00",
        ),
        (
            "linux",
            "Dec 31 23:30:00 srv sshd[14]: Failed password for invalid user ada from 192.0.2.1 port 22 ssh2",
            "2025-12-31T20:30",
        ),
        (
            "nginx",
            '192.0.2.1 - ada [01/Jan/2026:02:00:00 +0300] "GET / HTTP/1.1" 403 0 "-" "-"',
            "2025-12-31T23:00",
        ),
        (
            "windows",
            '{"Event":{"System":{"EventID":4625,"TimeCreated":{"@SystemTime":"2026-01-01T03:00:00Z"}},"EventData":{"IpAddress":"192.0.2.1","TargetUserName":"ada"}}}',
            "2026-01-01T03:00",
        ),
        (
            "json",
            '{"timestamp":"2026-01-01T02:00:00","action":"login","ip":"192.0.2.1","account":"ada","outcome":"failure"}',
            "2025-12-31T23:00",
        ),
    ],
)
def test_ingestion(client, kind, line, stamp):
    from app.worker import process

    login(client)
    res = client.post(
        "/api/ingest",
        params=dict(kind=kind, zone="Europe/Istanbul", reference="2026-01-01"),
        content=line + "\nbad",
    )
    assert res.status_code == 202
    assert process(m.db)
    assert not process(m.db)
    data = client.get(
        "/api/logs",
        params=dict(
            batch=res.json()["id"],
            kind=kind,
            ip="192.0.2.1",
            account="ada",
            outcome="failure",
            q="ADA",
            start="2025-12-30T00:00:00Z",
        ),
    ).json()
    (row,) = data["items"]
    assert row["occurred_at"].startswith(stamp)
    assert row["raw"] == line
    assert client.get("/api/logs?status=error").json()["items"][0]["line"] == 2
    assert not client.get("/api/logs?account=bob").json()["items"]


def test_new_year():
    from app.parsers import linux_time
    from zoneinfo import ZoneInfo
    from datetime import datetime

    zone = ZoneInfo("America/New_York")
    assert (
        linux_time(
            "Jan  1 00:01:00", zone, datetime.fromisoformat("2025-12-31T23:59:00-05:00")
        ).year
        == 2026
    )


def test_cleanup(client):
    from app.worker import cleanup, process
    from app.schema_v3 import b, e, r
    from datetime import datetime, timedelta, timezone

    login(client)
    for age in [91, 89]:
        uid = client.post(
            "/api/ingest?kind=json", content='{"timestamp":"2000-01-01","action":"a"}'
        ).json()["id"]
        process(m.db)
        with m.db.begin() as c:
            c.execute(
                b.update()
                .where(b.c.id == uid)
                .values(received=datetime.now(timezone.utc) - timedelta(days=age))
            )
    count = len(audit_rows(202))
    cleanup(m.db)
    with m.db.connect() as c:
        for table in [b, e, r]:
            assert c.scalar(sa.select(sa.func.count()).select_from(table)) == 1
    assert len(audit_rows(202)) == count == 2


def test_key_scope(client):
    login(client)
    key = client.post("/api/keys?kind=json").json()
    client.post("/api/logout")
    h = {"Authorization": "Bearer " + key["token"], "Origin": "bad"}
    assert client.get("/api/logs", headers=h).status_code == 401
    assert (
        client.post("/api/ingest?kind=json", headers=h, content="{}").status_code == 202
    )
    assert (
        client.post("/api/ingest?kind=linux", headers=h, content="bad").status_code
        == 403
    )
    login(client)
    assert client.delete("/api/keys/" + key["id"]).is_success
    assert (
        client.post(
            "/api/ingest?kind=json",
            headers={"Authorization": h["Authorization"]},
            content="{}",
        ).status_code
        == 401
    )


def test_limits_and_reader(client):
    login(client)
    assert (
        client.post("/api/ingest?kind=json", content="a" * 1048577).status_code == 413
    )
    assert (
        client.post("/api/ingest?kind=json&zone=bad", content="{}").status_code == 422
    )
    client.post("/api/users", json=dict(name="reader", password=pw, role="Viewer"))
    login(client, "reader")
    assert client.get("/api/logs").is_success
    assert client.post("/api/ingest?kind=json", content="{}").status_code == 403


def test_retry_and_pagination(client, monkeypatch):
    from app import worker
    from app.schema_v3 import b
    from datetime import datetime, timezone

    login(client)
    assert client.post(
        "/api/ingest?kind=json",
        content='{"action":"a","timestamp":"2026-01-01"}\n' * 51,
    ).is_success

    def unavailable(*args):
        raise RuntimeError()

    monkeypatch.setattr(worker, "parse", unavailable)
    for attempt in range(3):
        with m.db.begin() as c:
            c.execute(b.update().values(due=datetime.now(timezone.utc)))
        assert worker.process(m.db)
        with m.db.connect() as c:
            job = c.execute(sa.select(b)).one()
            assert job.attempts == attempt + 1
            assert job.state == ("failed" if attempt == 2 else "queued")
    assert not worker.process(m.db)
    first = client.get("/api/logs?status=failed").json()
    assert len(first["items"]) == 50
    last = client.get("/api/logs", params={"before": first["before"]}).json()
    assert last["before"] is None
    assert [row["line"] for row in last["items"]] == [1]


def test_zone_default():
    from pathlib import Path

    assert "defaultValue={Intl.DateTimeFormat().resolvedOptions().timeZone" in (
        Path(__file__).resolve().parents[2] / "frontend/src/Logs.tsx"
    ).read_text(encoding="utf8")


def test_repeat():
    from app.parsers import parse
    from datetime import datetime, timezone

    event = parse(
        "linux",
        "Dec 31 23:00:00 srv sshd: message repeated 10 times: [ Failed password for ada from 192.0.2.1 ]",
        timezone.utc,
        datetime.now(timezone.utc),
    )
    assert event["attributes"]["attempts"] == 10


def send_lines(client, *lines, kind="linux"):
    from app.worker import process

    assert (
        client.post("/api/ingest?kind=" + kind, content="\n".join(lines)).status_code
        == 202
    )
    assert process(m.db)
    assert not client.get("/api/logs?status=error").json()["items"]
    return client.get("/api/alerts").json()


def ssh(clock, n=1, state="Failed", account="ada", ip="192.0.2.1"):
    msg = f"{state} password for {account} from {ip} port 22"
    if n > 1:
        msg = f"message repeated {n} times: [ {msg} ]"
    return f"2026-12-17T12:{clock}Z srv sshd: {msg}"


def test_late_and_repeat(client):
    login(client)
    assert not send_lines(client, ssh("05:00", state="Accepted"), ssh("00:01", 9))
    items = send_lines(client, ssh("00:00"))
    critical = [x for x in items if x["rule"] == "success_after_failures"]
    assert len(items) == 2 and len(critical) == 1
    assert all(
        x["score"] == 75 and x["observed"] == 10 and len(x["evidence"]) == 3
        for x in critical
    )
    items = send_lines(client, ssh("00:02", 15))
    critical = [x for x in items if x["rule"] == "success_after_failures"]
    assert len(critical) == 1 and all(x["score"] == 85 for x in critical)


def test_spray(client):
    login(client)
    assert not send_lines(client, *[ssh("00:00", account=str(i % 4)) for i in range(8)])
    items = send_lines(client, ssh("05:00", account="extra"))
    assert len(items) == 1 and items[0]["rule"] == "password_spraying"
    assert items[0]["observed"] == 5


def test_version_and_window(client):
    login(client)
    config = client.get("/api/rules").json()["config"]
    for bad in [dict(failures=0), dict(success_weight=74), dict(sql="x")]:
        assert client.put("/api/rules", json=config | bad).status_code == 422
    assert (
        client.put("/api/rules", json=config | dict(failures=2)).json()["version"] == 2
    )
    assert not send_lines(client, ssh("00:00"), ssh("05:01"))
    items = send_lines(client, ssh("05:02", ip="192.0.2.2"))
    assert (
        len(items) == 1
        and items[0]["dimension"] == "account"
        and items[0]["version"] == 2
    )


def test_powershell_properties(client):
    import json

    login(client)

    def line(code):
        props = [None] * 20
        props[5] = {"Value": "ada"}
        props[19 if code == 4625 else 18] = {"Value": "192.0.2.1"}
        return json.dumps(
            dict(
                Id=code,
                Properties=props,
                MachineName="srv",
                TimeCreated="2026-12-17T12:00:00.0000000Z",
            )
        )

    items = send_lines(client, *([line(4625)] * 10 + [line(4624)]), kind="windows")
    assert sum(x["severity"] == "Kritik" for x in items) == 1


def test_pam_repeat(client):
    login(client)
    items = send_lines(
        client,
        "2026-12-17T12:00:00Z srv sshd[42]: message repeated 10 times: [ pam_unix(sshd:auth): authentication failure; rhost=192.0.2.1 user=ada ]",
    )
    assert {x["group_key"] for x in items} == {"192.0.2.1"}
    assert all(x["observed"] == 10 for x in items)


@pytest.mark.parametrize("split", [False, True])
def test_flood(client, split):
    login(client)
    failures = [ssh("01:00")] * 100
    ok = ssh("02:00", state="Accepted")
    if split:
        first = send_lines(client, *failures[:50], ok)
        result = send_lines(client, *([ssh("00:00")] * 50))
        assert {a["id"] for a in result} == {a["id"] for a in first}
    else:
        result = send_lines(client, *failures, ok)
    assert len(result) == 2
    assert {a["rule"]: a["score"] for a in result} == {
        "brute_force": 60,
        "success_after_failures": 85,
    }
    for a in result:
        assert a["observed"] == 100
        assert len(a["evidence"]) == 100 + (a["severity"] == "Kritik")
        assert a["first_seen"] < a["last_seen"] or not split


def test_operations(client):
    login(client)
    for role in ["Viewer", "Analyst"]:
        assert client.post(
            "/api/users", json=dict(name=role, role=role, password=pw)
        ).is_success
    token = client.post("/api/keys?kind=json").json()
    keys = client.get("/api/keys")
    assert token["token"] not in keys.text and keys.json()[0]["id"] == token["id"]
    aid = send_lines(client, ssh("01:00", 10))[0]["id"]
    url = f"/api/incidents/{aid}"
    login(client, "Viewer")
    assert client.get("/api/keys").status_code == 403
    assert client.patch(url, json=dict(note="test")).status_code == 403
    data = client.get("/api/dashboard").json()
    assert data["unread"] == 1 and len(data["items"]) == 1
    assert client.post("/api/read?through=1000").is_success
    assert client.get("/api/dashboard").json()["unread"] == 0
    login(client, "Analyst")
    assert client.get("/api/dashboard").json()["unread"] == 1
    assert client.patch(
        url, json=dict(note="incelendi", owner="analyst", status="closed")
    ).is_success
    assert client.get(url).json()["history"][0]["actor"] == "analyst"
    login(client)
    assert len(send_lines(client, ssh("09:00", 10))) == 2


def test_live(client):
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/api/live"):
        pass
    login(client)
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(
            "/api/live", headers={"origin": "https://example.org"}
        ),
    ):
        pass
    with client.websocket_connect("/api/live", headers={"origin": m.origin}) as ws:
        assert ws.receive_text() == "refresh"
        m.cache.publish("shield:changes", "refresh")
        assert ws.receive_text() == "refresh"


def test_rotating_groups_and_spray(client):
    login(client)
    first = send_lines(client, ssh("00:00", 10))[0]
    result = send_lines(
        client,
        ssh("00:01", ip="192.0.2.2"),
        *[ssh("00:02", account=str(i)) for i in range(7)],
    )
    assert len(result) == 2
    brute = next(x for x in result if x["rule"] == "brute_force")
    assert brute["id"] == first["id"] and brute["observed"] == 18
    assert next(x for x in result if x["rule"] == "password_spraying")["observed"] == 8
    assert client.get("/api/dashboard").json()["unread"] == 2


def test_insights_reports(client, monkeypatch):
    from app.insights import analyze

    assert client.get("/api/insights").status_code == 401
    login(client)
    monkeypatch.setenv("IP_FEED", '{"192.0.2.1":{"location":"TR","risk":7}}')
    send_lines(client, ssh("01:00", 10))
    assert analyze(m.db)
    assert not analyze(m.db)
    assert client.get("/api/alerts").json()[0]["score"] == 57
    data = client.get("/api/insights").json()
    assert data["latest"]["score"] is None and data["ips"][0]["location"] == "TR"
    path = "/api/reports?start=2026-12-17&end=2026-12-17&format="
    report = client.get(path + "csv")
    assert report.headers["X-Report-Count"] == "1"
    assert "brute" in report.text
    assert client.get(path + "pdf").content.startswith(b"%PDF")
    empty = client.get(path.replace("17", "16") + "csv")
    assert empty.headers["X-Report-Count"] == "0"
    assert "brute" not in empty.text
    assert (
        client.get(path.replace("end=2026-12-17", "end=2026-12-16") + "csv").status_code
        == 422
    )
    from app.reports import safe

    assert safe(" =1") == "' =1"


def test_isolation(client):
    from app.insights import analyze

    login(client)
    send_lines(
        client,
        *[
            ssh("00:00", state="Accepted", ip=f"192.0.2.{i}")
            for i in range(1, 51)
            for _ in range(1 + i % 4)
        ],
    )
    assert analyze(m.db)
    send_lines(
        client,
        *[ssh("00:00", state="Accepted").replace("T12", "T23") for _ in range(20)],
    )
    assert analyze(m.db)
    data = client.get("/api/insights").json()
    assert data["latest"]["training"] == 50 and data["latest"]["score"] > 0


def test_dashboard_login_counter(client):
    import json
    from datetime import datetime, timezone, timedelta

    login(client)
    stamp = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    send_lines(client, ssh("00:00", 4).replace("2026-12-17T12:00:00Z", stamp))
    send_lines(
        client,
        json.dumps(dict(timestamp=stamp, action="download", outcome="failure")),
        kind="json",
    )
    data = client.get("/api/dashboard").json()
    assert data["failures"] == 4 and data["events"] == 2
    assert data["timeline"][0]["action"] == "download"


@pytest.mark.parametrize("burst", [False, True])
def test_regular_hours(client, burst):
    from datetime import datetime, timedelta
    from app.insights import analyze, ins

    login(client)
    lines = [
        (datetime(2026, 12, 1) + timedelta(hours=h)).isoformat()
        + "Z "
        + ssh("00:00", state="Accepted", ip=f"192.0.2.{ip}").split(" ", 1)[1]
        for h in range(336)
        for ip in (1, 2)
    ]
    if burst:
        lines.extend([lines[-1]] * 19)
    send_lines(client, *lines)
    while analyze(m.db):
        pass
    with m.db.connect() as c:
        scores = c.scalars(
            sa.select(ins.c.score)
            .where(ins.c.score.is_not(None))
            .order_by(ins.c.raw_id)
        ).all()
    if burst:
        assert all(x > 0 for x in scores[-19:])
    else:
        assert len(scores) == 624
        assert sum(x > 0 for x in scores) / 624 < 0.02


def test_rebuild_preserves_reputation(client, monkeypatch):
    from app.insights import analyze, rebuild, ins
    from app.schema_v4 import alerts

    login(client)
    monkeypatch.setenv("IP_FEED", '{"192.0.2.1":{"location":"TR","risk":7}}')
    send_lines(client, ssh("01:00", 10))
    assert analyze(m.db)
    monkeypatch.delenv("IP_FEED")
    with m.db.begin() as c:
        c.execute(ins.update().values(score=0.4))
        risk = c.scalar(sa.select(alerts.c.risk))
        c.execute(alerts.update().values(score=67, risk=dict(risk, anomaly=10)))
        rebuild(c)
        assert c.scalar(sa.select(ins.c.score)) is None
        assert c.scalar(sa.select(alerts.c.score)) == 57
        assert c.scalar(sa.select(alerts.c.risk))["anomaly"] is None


def test_web_rules(client):
    login(client)
    paths = [".env", "a", "b", "c", "d", "e", "f", "g"]
    rows = send_lines(
        client,
        *[
            f'192.0.2.1 - ada [01/Jan/2026:02:00:00 +0300] "GET /{p} HTTP/1.1" 403 0 "-" "-"'
            for p in paths
        ],
        kind="nginx",
    )
    assert {x["rule"] for x in rows} == {"web_path", "web_scan", "web_denied"}

    send_lines(client, ssh("00:00", 10))
    chain = client.get("/api/incidents/" + str(rows[0]["id"])).json()["chain"]
    assert {x["kind"] for x in chain} == {"nginx", "linux"}
    assert chain[-1]["rule"] == "brute_force"


def test_ip_lists(client, monkeypatch):
    login(client)
    monkeypatch.setenv("BAD_IPS", "192.0.2.1")
    monkeypatch.setenv("TRUSTED_IPS", "192.0.2.1")
    assert not send_lines(client, ssh("01:00", 10))
    monkeypatch.delenv("TRUSTED_IPS")
    assert send_lines(client, ssh("09:00"))[0]["rule"] == "listed_ip"


def test_hook(client, monkeypatch):
    from app.hook import deliver
    from unittest.mock import patch

    login(client)
    send_lines(client, ssh("00:00", 10), ssh("00:01", state="Accepted"))
    with patch("app.hook.http.client.HTTPSConnection") as conn:
        monkeypatch.delenv("ALERT_WEBHOOK", raising=False)
        deliver(m.db, m.cache)
        assert not conn.called
        monkeypatch.setenv("ALERT_WEBHOOK", "https://example.org/hook")
        conn.return_value.getresponse.return_value.status = 204
        deliver(m.db, m.cache)
        deliver(m.db, m.cache)
        assert conn.call_count == 1


def test_totp(client):
    import time

    assert m.code_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1) == "287082"
    login(client)
    seed = client.post("/api/totp", json=dict(password=pw)).json()["seed"]
    otp = m.code_at(seed, int(time.time()) // 30)
    assert client.post("/api/totp", json=dict(password=pw, otp=otp)).is_success
    assert login(client).status_code == 401
    body = dict(name="root", password=pw, otp=otp)
    assert client.post("/api/login", json=body).status_code == 401
    with m.db.begin() as c:
        c.execute(m.factors.update().values(last=0))
    assert client.post("/api/login", json=body).is_success
    assert client.post("/api/login", json=body).status_code == 401


def test_health(client):
    from app.schema_v3 import b
    from datetime import datetime, timedelta

    login(client)
    send_lines(client, ssh("01:01"))
    m.cache.set("pulse:worker", "1")
    with m.db.begin() as c:
        c.execute(
            b.update().values(
                received=datetime.now(m.timezone.utc) - timedelta(hours=1)
            )
        )
    h = client.get("/api/health").json()
    assert (
        h["workers"]["worker"] and h["sources"][0]["stale"] and h["queue"]["done"] == 1
    )


def test_recovery(client):
    import time

    login(client)
    seed = client.post("/api/totp", json=dict(password=pw)).json()["seed"]
    otp = m.code_at(seed, int(time.time()) // 30)
    raw = client.post("/api/totp", json=dict(password=pw, otp=otp)).json()["codes"]
    assert len(set(raw)) == 8
    body = dict(name="root", password=pw, otp=raw[0])
    assert client.post("/api/login", json=body).is_success
    assert client.post("/api/login", json=body).status_code == 401
    with m.db.begin() as c:
        c.execute(m.factors.update().values(last=0))
    otp = m.code_at(seed, int(time.time()) // 30)
    assert client.post("/api/totp/renew", json=dict(password=pw, otp=otp)).is_success
    assert client.post("/api/login", json=dict(body, otp=raw[1])).status_code == 401
    assert client.post(
        "/api/totp/reset", json=dict(name="root", password=pw)
    ).is_success
    assert client.get("/api/me").status_code == 401
    assert login(client).is_success


def test_terminal_reset(client, monkeypatch):
    import runpy
    import sys
    import time

    login(client)
    seed = client.post("/api/totp", json=dict(password=pw)).json()["seed"]
    otp = m.code_at(seed, int(time.time()) // 30)
    assert client.post("/api/totp", json=dict(password=pw, otp=otp)).is_success
    with m.db.begin() as c:
        c.execute(m.u.update().values(role="Analyst"))
    assert (
        client.post("/api/totp/reset", json=dict(name="root", password=pw)).status_code
        == 403
    )
    monkeypatch.setattr(sys, "argv", ["reset_totp", "root"])
    runpy.run_module("app.reset_totp", run_name="__main__")
    with m.db.begin() as c:
        assert not c.scalar(sa.select(m.codes.c.uid))
        assert (
            c.scalar(sa.select(m.a.c.actor).where(m.a.c.action == "RESET TOTP"))
            == "terminal"
        )
    assert client.get("/api/me").status_code == 401
    assert login(client).is_success


@pytest.mark.parametrize(
    "body,status,reason",
    [
        (b"", 422, "empty_line"),
        (b"\n", 422, "empty_line"),
        (b" \t\r\n", 422, "empty_line"),
        (b"\xff\n", 422, "invalid_utf8"),
        (b"a\x00b", 422, "null_byte"),
        (b"a" * 65537 + b"\n", 413, "line_too_long"),
    ],
    ids=["empty", "newline", "whitespace", "encoding", "nul", "long"],
)
def test_rejected_record(client, body, status, reason):
    login(client)
    url = "/api/ingest?kind=linux"
    response = client.post(url, content=body)
    assert response.status_code == status
    assert response.headers["X-Ingest-Rejection"] == reason
    accepted = client.post(url, content=("ş" * 65536 + "\r\n").encode())
    assert accepted.status_code == 202
    assert accepted.json()["total"] == 1


def test_invalid_zone_is_retryable(client):
    login(client)
    response = client.post("/api/ingest?kind=linux&zone=bad", content=b"ok")
    assert response.status_code == 422
    assert "X-Ingest-Rejection" not in response.headers


def test_expired_ingestion_key(client):
    from datetime import datetime, timezone
    from app.schema_v3 import keys

    login(client)
    key = client.post("/api/keys?kind=linux").json()
    client.post("/api/logout")
    with m.db.begin() as c:
        c.execute(
            keys.update()
            .where(keys.c.digest == key["id"])
            .values(expires=datetime(2000, 1, 1, tzinfo=timezone.utc))
        )
    response = client.post(
        "/api/ingest?kind=linux",
        headers={"Authorization": "Bearer " + key["token"]},
        content=b"one\n",
    )
    assert response.status_code == 401
    assert "X-Ingest-Rejection" not in response.headers

"""V10 identity security: TOTP MFA, recovery codes, re-authentication,
session inventory and revocation, organization session policy."""

# ruff: noqa: F811
import time

import pyotp
from fastapi.testclient import TestClient

from tests.test_access import client, headers, login, m, pw  # noqa: F401


def enroll(cl, password=pw):
    secret = cl.post("/api/mfa/setup", json=dict(password=password)).json()["secret"]
    r = cl.post("/api/mfa/enable", json=dict(code=pyotp.TOTP(secret).now()))
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def mfa_login(cl, secret_or_code, name="root", offset=0):
    first = login(cl, name)
    assert first.status_code == 200 and first.json()["mfa_required"]
    assert "set-cookie" not in first.headers
    code = (
        pyotp.TOTP(secret_or_code).at(time.time() + offset)
        if len(secret_or_code) == 32
        else secret_or_code
    )
    return cl.post(
        "/api/login/mfa", json=dict(challenge=first.json()["challenge"], code=code)
    )


def add(cl, name, role="Analyst"):
    r = cl.post("/api/users", json=dict(name=name, password=pw, role=role))
    assert r.status_code == 200, r.text
    return next(x["id"] for x in cl.get("/api/users").json() if x["name"] == name)


def test_enrollment_requires_password_and_valid_code(client):
    login(client)
    assert client.post("/api/mfa/setup", json=dict(password="wrong")).status_code == 422
    secret = client.post("/api/mfa/setup", json=dict(password=pw)).json()["secret"]
    assert client.post("/api/mfa/enable", json=dict(code="000000")).status_code == 422
    r = client.post("/api/mfa/enable", json=dict(code=pyotp.TOTP(secret).now()))
    codes = r.json()["recovery_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10
    st = client.get("/api/mfa").json()
    assert st["enabled"] and st["recovery_remaining"] == 10
    # Secrets at rest are encrypted, recovery codes are hashed.
    with m.db.connect() as c:
        row = c.exec_driver_sql(
            "SELECT mfa_secret FROM users WHERE name='root'"
        ).scalar()
        stored = {
            x for (x,) in c.exec_driver_sql("SELECT code_hash FROM recovery_codes")
        }
    assert secret not in row and not stored & set(codes)
    assert client.post("/api/mfa/setup", json=dict(password=pw)).status_code == 409


def test_login_needs_second_factor_and_codes_are_single_use(client):
    login(client)
    secret, codes = enroll(client)
    client.post("/api/logout")
    cl = TestClient(m.app, headers=headers)
    # Password alone gives no session.
    first = login(cl)
    assert first.json()["mfa_required"] and cl.get("/api/me").status_code == 401
    bad = cl.post(
        "/api/login/mfa", json=dict(challenge=first.json()["challenge"], code="123456")
    )
    assert bad.status_code == 401 and "Kod" in bad.json()["detail"]
    assert mfa_login(cl, secret, offset=30).status_code == 200
    assert cl.get("/api/me").json()["name"] == "root"
    # The same (or an older) time step is never accepted again.
    cl2 = TestClient(m.app, headers=headers)
    assert mfa_login(cl2, secret, offset=30).status_code == 401
    assert mfa_login(cl2, secret, offset=0).status_code == 401
    # Recovery code: once.
    assert mfa_login(cl2, codes[0]).status_code == 200
    cl3 = TestClient(m.app, headers=headers)
    assert mfa_login(cl3, codes[0]).status_code == 401
    assert cl2.get("/api/mfa").json()["recovery_remaining"] == 9


def test_challenge_is_bounded(client):
    login(client)
    secret, _ = enroll(client)
    cl = TestClient(m.app, headers=headers)
    ch = login(cl).json()["challenge"]
    for _ in range(5):
        assert (
            cl.post(
                "/api/login/mfa", json=dict(challenge=ch, code="111111")
            ).status_code
            == 401
        )
    good = pyotp.TOTP(secret).at(time.time() + 30)
    assert (
        cl.post("/api/login/mfa", json=dict(challenge=ch, code=good)).status_code == 429
    )
    assert (
        cl.post("/api/login/mfa", json=dict(challenge=ch, code=good)).status_code == 401
    )
    unknown = cl.post("/api/login/mfa", json=dict(challenge="x" * 43, code=good))
    assert unknown.status_code == 401 and unknown.json()["detail"] == bad_detail()


def bad_detail():
    from app.identity import GENERIC

    return GENERIC


def test_org_mfa_requirement_restricts_until_enrolled(client):
    login(client)
    add(client, "ana")
    policy = dict(mfa_required=True, session_idle=900, session_lifetime=28800)
    # An admin cannot require MFA without having it.
    assert client.put("/api/orgs/security", json=policy).status_code == 409
    enroll(client)
    assert client.put("/api/orgs/security", json=policy).status_code == 200
    ana = TestClient(m.app, headers=headers)
    assert login(ana, "ana").status_code == 200
    blocked = ana.get("/api/alerts")
    assert blocked.status_code == 403 and blocked.headers["x-cs-mfa-setup"] == "1"
    assert ana.get("/api/me").status_code == 200
    secret, _ = enroll(ana)
    assert ana.get("/api/alerts").status_code == 200
    # Members cannot drop MFA while the organization requires it.
    code = pyotp.TOTP(secret).at(time.time() + 30)
    r = ana.post("/api/mfa/disable", json=dict(password=pw, code=code))
    assert r.status_code == 409
    sec = client.get("/api/orgs/security").json()
    assert sec["members"] == 2 and sec["mfa_enrolled"] == 2


def test_sensitive_actions_need_recent_authentication(client, monkeypatch):
    start = m.now()
    elapsed = 0
    monkeypatch.setattr(m, "now", lambda: start + elapsed)
    login(client)
    add(client, "ana")
    elapsed = 700
    client.post("/api/activity")
    r = client.post("/api/users", json=dict(name="bea", password=pw, role="Viewer"))
    assert r.status_code == 403 and r.headers["x-cs-reauth"] == "1"
    # Non-sensitive reads keep working.
    assert client.get("/api/users").status_code == 200
    assert client.post("/api/reauth", json=dict(password="bad")).status_code == 422
    assert client.post("/api/reauth", json=dict(password=pw)).status_code == 200
    add(client, "bea", "Viewer")


def test_reauth_requires_second_factor_when_enrolled(client, monkeypatch):
    login(client)
    secret, _ = enroll(client)
    start = m.now()
    monkeypatch.setattr(m, "now", lambda: start + 700)
    assert client.post("/api/reauth", json=dict(password=pw)).status_code == 422
    code = pyotp.TOTP(secret).at(time.time() + 30)
    assert (
        client.post("/api/reauth", json=dict(password=pw, code=code)).status_code == 200
    )


def test_session_inventory_and_revocation(client):
    login(client)
    uid = add(client, "ana")
    a1, a2 = TestClient(m.app, headers=headers), TestClient(m.app, headers=headers)
    login(a1, "ana")
    login(a2, "ana")
    mine = a1.get("/api/sessions").json()
    assert len(mine) == 2 and sum(x["current"] for x in mine) == 1
    other = next(x for x in mine if not x["current"])
    # Another user's session id is not found, not revoked.
    assert client.delete(f"/api/sessions/{other['id']}").status_code == 404
    assert a2.get("/api/me").status_code == 200
    assert a1.delete(f"/api/sessions/{other['id']}").status_code == 200
    assert a2.get("/api/me").status_code == 401
    login(a2, "ana")
    assert a1.post("/api/sessions/revoke-others").json()["revoked"] == 1
    assert a2.get("/api/me").status_code == 401
    # Admin: a member's sessions in this organization.
    assert len(client.get(f"/api/users/{uid}/sessions").json()) == 1
    assert client.delete(f"/api/users/{uid}/sessions").json()["revoked"] == 1
    assert a1.get("/api/me").status_code == 401
    # Analysts cannot list or revoke other members' sessions.
    login(a1, "ana")
    assert a1.get(f"/api/users/{uid}/sessions").status_code == 403
    assert a1.post("/api/orgs/sessions/revoke").status_code == 403


def test_admin_mfa_reset_ends_sessions(client):
    login(client)
    uid = add(client, "ana")
    ana = TestClient(m.app, headers=headers)
    login(ana, "ana")
    enroll(ana)
    assert (
        client.delete(
            f"/api/users/{client.get('/api/me').json()['id']}/mfa"
        ).status_code
        == 409
    )
    assert client.delete(f"/api/users/{uid}/mfa").status_code == 200
    assert ana.get("/api/me").status_code == 401
    again = login(ana, "ana").json()
    assert (
        "mfa_required" not in again and ana.get("/api/mfa").json()["enabled"] is False
    )
    audit = client.get("/api/audit?category=security").json()
    assert any("sıfırlandı" in x["action"] for x in audit)


def test_session_policy_controls_cookie_lifetime(client):
    login(client)
    bad = dict(mfa_required=False, session_idle=10, session_lifetime=900)
    assert client.put("/api/orgs/security", json=bad).status_code == 422
    ok = dict(mfa_required=False, session_idle=300, session_lifetime=900)
    assert client.put("/api/orgs/security", json=ok).status_code == 200
    res = login(client)
    assert "Max-Age=900" in res.headers["set-cookie"]


def test_new_address_login_notifies_the_account(client):
    login(client)
    add(client, "ana")
    a = TestClient(m.app, headers={**headers, "X-Real-IP": "198.51.100.7"})
    assert login(a, "ana").status_code == 200
    assert not [
        x for x in a.get("/api/notifications").json()["items"] if "adresten" in str(x)
    ]
    b = TestClient(m.app, headers={**headers, "X-Real-IP": "203.0.113.9"})
    assert login(b, "ana").status_code == 200
    notes = b.get("/api/notifications").json()["items"]
    assert any("203.0.113.9" in str(x) for x in notes)


def test_login_errors_do_not_reveal_accounts(client):
    login(client)
    enroll(client)
    cl = TestClient(m.app, headers=headers)
    wrong_pw = login(cl, "root", "x" * 20)
    no_user = login(cl, "nobody", "x" * 20)
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json()


def test_lost_challenge_does_not_consume_recovery_code(client, monkeypatch):
    login(client)
    _, codes = enroll(client)
    client.post("/api/logout")
    with monkeypatch.context() as patch:
        patch.setattr(m.cache, "delete", lambda key: 0)
        assert mfa_login(client, codes[0]).status_code == 401
    assert client.get("/api/me").status_code == 401
    assert mfa_login(client, codes[0]).status_code == 200

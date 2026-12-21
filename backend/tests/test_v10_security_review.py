"""V10 security regression review: API responses carry no secrets or
credential material, evidence is never rendered, and security headers and
limits stay in place. Mapped to OWASP categories in docs/SECURITY_REVIEW.md."""

# ruff: noqa: F811
from tests.test_access import client, login, m, send_lines, ssh  # noqa: F401

FORBIDDEN = {
    "password",
    "password_hash",
    "hash",
    "mfa_secret",
    "mfa_pending",
    "mfa_last_step",
    "code_hash",
    "digest",
    "token_hash",
    "content",
}


def keys(value, path=""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k, path + "/" + k
            yield from keys(v, path + "/" + k)
    elif isinstance(value, list):
        for v in value:
            yield from keys(v, path)


def test_responses_carry_no_secrets(client):
    login(client)
    enroll = client.post(
        "/api/mfa/setup",
        json=dict(password=__import__("tests.test_access", fromlist=["pw"]).pw),
    )
    assert enroll.is_success
    secret = enroll.json()["secret"]
    send_lines(client, ssh("00:00", 12, ip="192.0.2.140"))
    iid = client.get("/api/incidents").json()["items"][0]["id"]
    client.post(
        f"/api/incidents/{iid}/evidence/files?name=a.txt", content=b"evidence-body"
    )
    uid = client.get("/api/users").json()[0]["id"]
    cookie = next(iter(client.cookies.values()))
    paths = [
        "/api/me",
        "/api/users",
        "/api/sessions",
        f"/api/users/{uid}/sessions",
        "/api/mfa",
        "/api/orgs",
        "/api/orgs/security",
        "/api/sources",
        "/api/audit",
        "/api/incidents",
        f"/api/incidents/{iid}",
        f"/api/incidents/{iid}/workspace",
        f"/api/incidents/{iid}/graph",
        f"/api/incidents/{iid}/handover",
        f"/api/incidents/{iid}/evidence/manifest",
        "/api/approvals",
        "/api/governance",
        "/api/compliance/workspace",
        "/api/queue",
        "/api/notifications",
        "/api/connectors",
        "/api/settings",
        "/api/health/details",
    ]
    for path in paths:
        r = client.get(path)
        if r.status_code == 404:
            continue
        assert r.status_code == 200, (path, r.status_code)
        text = r.text
        assert secret not in text, path
        assert cookie not in text, path
        assert "evidence-body" not in text, path
        found = {(k, p) for k, p in keys(r.json()) if k in FORBIDDEN}
        # audit entries describe changes, never credential values
        assert not found, (path, found)


def test_security_headers_on_api_responses(client):
    login(client)
    r = client.get("/api/me")
    assert r.headers.get("cache-control") == "no-store"
    assert r.headers.get("x-request-id")
    r = client.get("/api/does-not-exist")
    assert r.status_code in (403, 404) and "Traceback" not in r.text


def test_csrf_and_origin_are_required_for_writes(client):
    from fastapi.testclient import TestClient

    login(client)
    bare = TestClient(m.app)
    bare.cookies.update(client.cookies)
    assert bare.post("/api/incidents", json=dict(title="x")).status_code == 403
    evil = TestClient(m.app, headers={"Origin": "https://evil.example", "X-CSRF": "1"})
    evil.cookies.update(client.cookies)
    assert (
        evil.put("/api/governance", json=dict(separation_of_duties=True)).status_code
        == 403
    )

# ruff: noqa: F811
import base64
import hashlib
import time
from urllib.parse import parse_qs, urlsplit
import httpx
import jwt
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from tests.test_access import client, m, login  # noqa: F401
from app import oidc


@pytest.fixture
def idp(client, monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with m.db.connect() as c:
        uid = c.scalar(sa.select(m.u10.c.id))
    cfg = oidc.Provider(
        issuer="https://idp.test",
        authorize="https://idp.test/authorize",
        token="https://idp.test/token",
        client_id="shield",
        secret="fixture",
        public_key=key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode(),
        org=1,
        tenant="acme",
        subjects={"subject": uid},
        roles={"soc": "Admin", "read": "Viewer"},
        local_login=False,
    )
    monkeypatch.setattr(oidc, "provider", cfg)
    original = httpx.Client

    def begin(**overrides):
        res = client.get("/api/oidc/start", follow_redirects=False)
        params = parse_qs(urlsplit(res.headers["location"]).query)

        def token(req):
            data = parse_qs(req.content.decode())
            verifier = data["code_verifier"][0].encode()
            assert data["code"] == ["mock-code"]
            assert params["code_challenge"] == [
                base64.urlsafe_b64encode(hashlib.sha256(verifier).digest())
                .decode()
                .rstrip("=")
            ]
            assert params["redirect_uri"] == data["redirect_uri"]
            now = int(time.time())
            claims = dict(
                iss=cfg.issuer,
                aud=cfg.client_id,
                sub="subject",
                tenant="acme",
                role="soc",
                exp=now + 90,
                iat=now,
                auth_time=now,
                nonce=params["nonce"][0],
            )
            claims.update(overrides)
            return httpx.Response(
                200, json={"id_token": jwt.encode(claims, key, algorithm="RS256")}
            )

        monkeypatch.setattr(
            oidc.httpx,
            "Client",
            lambda **kw: original(transport=httpx.MockTransport(token), **kw),
        )
        return {"code": "mock-code", "state": params["state"][0]}

    return begin


def test_sso_binding_and_expiry(client, idp):
    assert login(client).status_code == 401
    request = idp()
    assert client.post("/api/oidc/callback", json=request).json()["role"] == "Admin"
    assert client.post("/api/oidc/callback", json=request).status_code == 401
    assert client.get("/api/me").json()["org"] == 1
    assert client.post("/api/orgs/switch", json={"org": 1}).status_code == 403
    with m.db.begin() as c:
        sess = c.execute(sa.select(m.s10)).one()
        assert sess.deadline - sess.created <= 90
        c.execute(m.s10.update().values(reauth_at=1))
    assert (
        client.post("/api/reauth", json={"password": "somepassword"}).headers[
            "x-cs-reauth"
        ]
        == "oidc"
    )
    with m.db.begin() as c:
        c.execute(m.s10.update().values(expires=1))
    assert client.get("/api/me").status_code == 401


@pytest.mark.parametrize(
    "change",
    [
        dict(tenant="other"),
        dict(sub="other"),
        dict(aud="other"),
        dict(iss="other"),
        dict(nonce="other"),
        dict(auth_time=1),
        dict(exp=1),
        dict(role="read"),
    ],
)
def test_bad_claim(client, idp, change):
    assert client.post("/api/oidc/callback", json=idp(**change)).status_code in (
        401,
        403,
    )
    assert client.get("/api/me").status_code == 401


def test_sso_mfa(client, idp):
    from tests.test_v10_identity import enroll

    cfg = oidc.provider
    cfg.local_login = True
    assert login(client).is_success
    _, codes = enroll(client)
    client.post("/api/logout")
    cfg.local_login = False
    data = client.post("/api/oidc/callback", json=idp()).json()
    assert data["mfa_required"] and data["challenge"]
    assert client.get("/api/me").status_code == 401
    result = client.post(
        "/api/login/mfa", json={"challenge": data["challenge"], "code": codes[0]}
    )
    assert result.is_success
    assert client.get("/api/me").json()["org"] == 1
    assert client.post("/api/orgs/switch", json={"org": 1}).status_code == 403

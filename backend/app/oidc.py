"""Single pinned OIDC issuer. Bind immutable subjects to provisioned memberships."""

import base64
import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Literal
from urllib.parse import urlencode, urlsplit

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
import httpx
import jwt
import sqlalchemy as sa
from fastapi import HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from .tenancy import ORG


class Provider(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    issuer: str
    authorize: str
    token: str
    client_id: str = Field(min_length=1)
    secret: SecretStr = Field(min_length=1)
    public_key: str
    org: int = Field(gt=0)
    tenant: str = Field(min_length=1)
    subjects: dict[str, str]
    roles: dict[str, Literal["Viewer", "Analyst", "Admin"]]
    local_login: bool = True


def load():
    path = os.getenv("CS_OIDC_FILE")
    if not path:
        return None
    try:
        p = Provider.model_validate_json(Path(path).read_bytes())
        for value in (p.issuer, p.authorize, p.token):
            url = urlsplit(value)
            if (
                url.scheme != "https"
                or not url.hostname
                or url.username
                or url.fragment
                or url.query
            ):
                raise ValueError
        key = load_pem_public_key(p.public_key.encode())
        if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
            raise ValueError
        return p
    except Exception:
        raise RuntimeError("Invalid OIDC configuration") from None


provider = load()
denied = "OIDC authentication failed"


def local_allowed(org):
    return not provider or org != provider.org or provider.local_login


def marker(uid, role):
    policy = provider.model_dump_json(exclude={"secret"})
    return "s" + hashlib.sha256(f"{uid}:{role}:{policy}".encode()).hexdigest()[:12]


def allowed(sid, org, uid, role, platform):
    if (sid or "").startswith("s"):
        return bool(
            provider
            and provider.org == org
            and not platform
            and sid.startswith(marker(uid, role))
        )
    return local_allowed(org)


class Callback(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    state: str = Field(pattern=r"^[a-zA-Z0-9_-]{43}$")
    code: SecretStr = Field(min_length=1, max_length=4096)


def exchange(p, code, flow):
    with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
        response = client.post(
            p.token,
            auth=(p.client_id, p.secret.get_secret_value()),
            data=dict(
                grant_type="authorization_code",
                code=code,
                redirect_uri=flow["redirect"],
                code_verifier=flow["verifier"],
            ),
        )
        response.raise_for_status()
        token = response.json()["id_token"]
    keys = ["exp", "iat", "iss", "aud", "sub", "auth_time", "nonce", "tenant", "role"]
    claims = jwt.decode(
        token,
        p.public_key,
        algorithms=["RS256"],
        issuer=p.issuer,
        audience=p.client_id,
        options={"require": keys, "strict_aud": True},
    )
    if (
        claims["nonce"] != flow["nonce"]
        or claims["tenant"] != p.tenant
        or claims.get("azp", p.client_id) != p.client_id
        or not flow["start"] - 5 <= claims["auth_time"] <= time.time() + 5
    ):
        raise ValueError
    return p.subjects[claims["sub"]], p.roles[claims["role"]], int(claims["exp"])


def register(m):
    @m.app.get("/api/oidc/status")
    def status():
        return {"enabled": bool(provider)}

    @m.app.get("/api/oidc/start")
    def start():
        if not provider:
            raise HTTPException(404, denied)
        state, nonce, verifier, binding = (secrets.token_urlsafe(32) for _ in range(4))
        redirect = m.origin + "/oidc/callback"
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        flow = dict(
            nonce=nonce, verifier=verifier, redirect=redirect, start=int(time.time())
        )
        m.cache.set(f"oidc:{state}:{binding}", json.dumps(flow), ex=300)
        params = dict(
            client_id=provider.client_id,
            scope="openid",
            response_type="code",
            redirect_uri=redirect,
            nonce=nonce,
            state=state,
            max_age=0,
            prompt="login",
            code_challenge=challenge,
            code_challenge_method="S256",
        )
        res = RedirectResponse(provider.authorize + "?" + urlencode(params), 303)
        res.set_cookie(
            "oidc_flow",
            binding,
            httponly=True,
            secure=m.origin.startswith("https://"),
            samesite="lax",
            max_age=300,
        )
        return res

    @m.app.post("/api/oidc/callback")
    def callback(data: Callback, r: Request, response: Response):
        p = provider
        binding = r.cookies.get("oidc_flow", "")
        if not p or len(binding) != 43:
            raise HTTPException(401, denied)
        flow = m.cache.getdel(f"oidc:{data.state}:{binding}")
        if not flow:
            raise HTTPException(401, denied)
        try:
            uid, role, expires = exchange(
                p, data.code.get_secret_value(), json.loads(flow)
            )
        except Exception:
            raise HTTPException(401, denied) from None
        response.delete_cookie("oidc_flow")
        with m.db.begin() as c:
            row = c.execute(
                sa.select(m.u10)
                .where(m.u10.c.id == uid, m.u10.c.active)
                .with_for_update()
            ).first()
            member = c.scalar(
                sa.select(m.ms.c.role).where(
                    m.ms.c.org_id == p.org, m.ms.c.user_id == uid, m.ms.c.active
                )
            )
            if not row or row.platform_admin or role != member:
                raise HTTPException(403, denied)
            ORG.set(p.org)
            r.state.actor = row.name
            r.state.category = "security"
            if row.mfa_enabled:
                challenge = secrets.token_urlsafe(32)
                payload = json.dumps([uid, p.org, role, expires, marker(uid, role)])
                m.cache.set(
                    "mfa:" + challenge,
                    "sso:" + payload,
                    ex=m.identity.CHALLENGE_SECONDS,
                )
                result = dict(mfa_required=True, challenge=challenge)
            else:
                m.identity.issue_session(
                    m, c, r, response, row, p.org, False, (role, expires)
                )
                result = dict(id=uid, name=row.name, active=True, role=role, org=p.org)
            m.record(c, r, 200)
        r.state.logged = True
        return result

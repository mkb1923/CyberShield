import logging
import os
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

import redis
import sqlalchemy as sa
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator
from starlette.concurrency import run_in_threadpool

from . import (
    assets as asset_routes,
)
from . import (
    compliance,
    custom_rules,
    hunt,
    identity,
    connectors,
    correlation,
    governance,
    queue as queue_routes,
    incidents,
    intel,
    investigation,
    logs,
    notify,
    operations,
    playbooks,
    reports,
    response,
    risk_history,
    soc,
    tenancy,
)
from . import (
    orgs as org_routes,
)
from .db import connect
from .detection import Rules, current, links, versions
from .observability import metrics, setup_logging
from . import oidc
from . import audit_bundle
from . import stix
from . import metrics as shared_metrics
from .schema_v1 import sessions as s
from .schema_v1 import settings
from .schema_v1 import users as u
from .schema_v9 import (
    audit as a9,
)
from .schema_v9 import (
    memberships as ms,
)
from .schema_v9 import (
    sessions as s9,
)
from .schema_v10 import organizations as o10
from .schema_v10 import sessions as s10
from .schema_v10 import users as u10
from .tenancy import ORG, SYSTEM

a = a9  # audit table (tests and older modules use main.a)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
db = connect()
cache = redis.Redis(
    host=os.getenv("REDIS_HOST", "redis"),
    port=int(os.getenv("REDIS_PORT", "6379")),
    socket_timeout=2,
    socket_connect_timeout=2,
)
ph = PasswordHasher()
dummy = ph.hash(secrets.token_hex())
origin = os.getenv("ORIGIN", "http://localhost:8080")
if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d{1,5})?", origin):
    raise SystemExit("ORIGIN must be scheme://host[:port] without a path")
# X-Real-IP is only trusted behind the bundled reverse proxy.
trust_proxy = os.getenv("TRUST_PROXY", "1") == "1"
log = setup_logging().getChild("api")
RANK = {"Viewer": 0, "Analyst": 1, "Admin": 2}
# Backend authorization policy: first match wins, anything else is Admin-only.
POLICY = [
    (
        {"GET"},
        r"/api/(me|logs|alerts|alerts/export|dashboard|insights|reports|reports/summary|notifications"
        r"|incidents|incidents/export|incidents/\d+|incidents/\d+/report|soc/overview"
        r"|health/details|catalog|intel/iocs|intel/sources|intel/mitre|intel/ip/[^/]+"
        r"|assets|response/actions|response/policies"
        r"|orgs|sources|assets/\d+|hunt/saved|hunt/fields|rules/custom|rules/custom/[a-z0-9_]+"
        r"|rules/stats|playbooks|playbooks/runs|notifications/prefs|compliance|soc/posture"
        r"|incidents/\d+/workspace|sla)",
        "Viewer",
    ),
    ({"POST"}, r"/api/(logout|activity|read|orgs/switch|hunt/search)", "Viewer"),
    # Own identity: MFA enrollment, re-authentication, own sessions.
    ({"GET"}, r"/api/(mfa|sessions)", "Viewer"),
    (
        {"POST"},
        r"/api/(mfa/(setup|enable|disable|recovery)|reauth|sessions/revoke-others"
        r"|sessions/revoke-all)",
        "Viewer",
    ),
    ({"DELETE"}, r"/api/sessions/(?:[0-9a-f]{32}|s[0-9a-f]{31})", "Viewer"),
    ({"GET"}, r"/api/(correlations/config|suppressions|rules/quality)", "Viewer"),
    ({"GET"}, r"/api/(connectors|batches/[0-9a-f-]{32,36}/errors)", "Viewer"),
    # V10 workbench, governance, evidence and compliance workspace.
    (
        {"GET"},
        r"/api/(incidents/\d+/(graph|handover|review|evidence/manifest)|governance"
        r"|playbooks/\d+/versions|compliance/workspace)",
        "Viewer",
    ),
    ({"GET"}, r"/api/(approvals|reviews/due|evidence/\d+)", "Analyst"),
    (
        {"POST"},
        r"/api/incidents/\d+/evidence/files",
        "Analyst",
    ),
    ({"PUT"}, r"/api/incidents/\d+/review", "Analyst"),
    ({"POST"}, r"/api/alerts/\d+/suppress", "Analyst"),
    ({"DELETE"}, r"/api/suppressions/\d+", "Analyst"),
    ({"PUT"}, r"/api/notifications/prefs", "Viewer"),
    (
        {"POST"},
        r"/api/(hunt/saved|hunt/incident|rules/custom/test|playbooks/\d+/run"
        r"|incidents/\d+/(tasks|links|comments|merge|escalate))",
        "Analyst",
    ),
    ({"PATCH"}, r"/api/incidents/\d+/(tasks/\d+|meta)", "Analyst"),
    ({"DELETE"}, r"/api/(hunt/saved/\d+|incidents/\d+/links/\d+)", "Analyst"),
    ({"POST"}, r"/api/incidents(/\d+/(evidence|alerts))?", "Analyst"),
    ({"PATCH"}, r"/api/incidents/\d+", "Analyst"),
    ({"DELETE"}, r"/api/incidents/\d+/evidence/\d+", "Analyst"),
    ({"POST"}, r"/api/intel/iocs(/\d+/deactivate)?", "Analyst"),
    ({"GET"}, r"/api/risk/history", "Analyst"),
    ({"POST"}, r"/api/response/actions", "Analyst"),
]
POLICY = [(m, re.compile(p), role) for m, p, role in POLICY]
QUIET = {
    ("GET", "/api/me"),
    ("POST", "/api/activity"),
    ("GET", "/api/soc/overview"),
    ("GET", "/api/health/details"),
    ("GET", "/api/notifications"),
}


def required_role(method, path):
    for methods, rx, role in POLICY:
        if method in methods and rx.fullmatch(path):
            return role
    return "Admin"


Role = Literal["Admin", "Analyst", "Viewer"]
public = (u.c.id, u.c.name, u.c.role, u.c.active)
member_public = (u.c.id, u.c.name, ms.c.role, ms.c.active)


members = tenancy.members


IDLE = 900
LIFETIME = 8 * 3600


def now():
    return int(time.time())


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Credentials(Input):
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]{3,50}$")
    password: SecretStr = Field(min_length=12, max_length=128)


class Create(Credentials):
    role: Role

    @model_validator(mode="after")
    def distinct(self):
        if self.name.lower() in self.password.get_secret_value().lower():
            raise ValueError("Parola kullanıcı adını içeremez")
        return self


class Change(Input):
    role: Role
    active: bool
    password: SecretStr | None = Field(default=None, min_length=12, max_length=128)


class Retention(Input):
    retention_days: int = Field(ge=1, le=3650)


SENSITIVE = re.compile(
    r"pass|token|secret|digest|authorization|api_?key|cookie", re.IGNORECASE
)


def redact(value):
    """Mask credential-like fields anywhere in an audit before/after payload."""
    if isinstance(value, dict):
        return {
            k: "[redacted]" if SENSITIVE.search(str(k)) and v else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def record(c, r, status):
    route = next(
        (item.path for item in app.routes if item.path_regex.fullmatch(r.url.path)),
        "unknown",
    )
    org = ORG.get()
    c.execute(
        a9.insert().values(
            org_id=org if org > 0 else None,
            category=getattr(r.state, "category", None),
            resource=getattr(r.state, "resource", None),
            changes=redact(getattr(r.state, "changes", None)),
            at=datetime.now(timezone.utc),
            actor=r.state.actor,
            action=getattr(
                r.state, "summary", getattr(r, "method", "WS") + " " + route
            ),
            target=r.state.target,
            ip=r.state.ip,
            status=status,
            request_id=r.state.rid,
        )
    )


def digest(r):
    return sha256(r.cookies.get("sid", "").encode()).hexdigest()


def login_limited(key, limit=10):
    # Only the first attempt sets the deadline, including under concurrency.
    return cache.pipeline().incr(key).expire(key, 60, nx=True).execute()[0] > limit


PROBES = {"/api/health", "/api/ready", "/api/livez"}


def prepare(r):
    if r.url.path in PROBES:
        # Liveness probes must work without Redis and are not rate limited.
        return
    if (
        cache.pipeline()
        .incr(key := "api:" + r.state.ip)
        .expire(key, 60, nx=True)
        .execute()[0]
        > 240
    ):
        return 429
    if r.url.path in ("/api/ingest", "/api/ingest/webhook") and r.method == "POST":
        if login_limited("ingest-ip:" + r.state.ip, 120):
            return 429
    if r.url.path in ("/api/intel/stix", "/api/audit/bundle"):
        if login_limited("exchange:" + r.state.ip, 20):
            return 429
    if r.url.path == "/api/oidc/status":
        return
    if r.url.path in ("/api/oidc/start", "/api/oidc/callback"):
        return 429 if login_limited("oidc:" + r.state.ip) else None
    if r.url.path == "/api/login/mfa":
        # Bounded per challenge and per account in the handler.
        return
    if r.url.path == "/api/login":
        key = "login:" + r.state.ip
        if login_limited(key):
            return 429
        return
    if (
        r.url.path == "/api/metrics"
        and r.method == "GET"
        and shared_metrics.scraper(r.headers.get("authorization", ""))
    ):
        # Prometheus scrape token: platform-wide aggregates, no tenant labels.
        r.state.org = SYSTEM
        r.state.actor = "metrics-scraper"
        return
    with db.connect() as c:
        if (
            r.url.path in ("/api/ingest", "/api/ingest/webhook")
            and r.method == "POST"
            and r.headers.get("authorization", "").startswith("Bearer ")
        ):
            status = logs.authorize(c, r)
            if status:
                return status
            if login_limited("ingest-key:" + r.state.key_digest, 120):
                return 429
            return None
        row = (
            c.execute(
                sa.select(
                    u10.c.id,
                    u10.c.name,
                    u10.c.active,
                    s10.c.org_id,
                    u10.c.platform_admin,
                    u10.c.mfa_enabled,
                    s10.c.sid,
                    s10.c.mfa_at,
                    s10.c.reauth_at,
                )
                .select_from(u10.join(s10, s10.c.user_id == u10.c.id))
                .where(s10.c.digest == digest(r), s10.c.expires > now(), u10.c.active)
            )
            .mappings()
            .first()
        )
        if not row:
            return 401
        member = c.execute(
            sa.select(ms.c.org_id, ms.c.role, o10.c.name, o10.c.mfa_required)
            .join(o10, o10.c.id == ms.c.org_id)
            .where(ms.c.user_id == row.id, ms.c.active)
            .where(ms.c.org_id == row.org_id if row.org_id else sa.true())
            .order_by(ms.c.org_id)
            .limit(1)
        ).first()
        if not member or not oidc.allowed(
            row.sid, member.org_id, row.id, member.role, row.platform_admin
        ):
            return 401
        r.state.org = member.org_id
        r.state.user = dict(
            id=row.id,
            name=row.name,
            role=member.role,
            active=row.active,
            org=member.org_id,
            org_name=member.name,
            platform_admin=bool(row.platform_admin),
            mfa_enabled=bool(row.mfa_enabled),
            mfa_required=bool(member.mfa_required),
        )
        r.state.session = dict(sid=row.sid, mfa_at=row.mfa_at, reauth_at=row.reauth_at)
        r.state.actor = row.name
        if (
            identity.restricted(r.state.user, r.state.session)
            and (
                r.method,
                r.url.path,
            )
            not in identity.RESTRICTED_OK
        ):
            return 403, "MFA kurulumu gerekli", {"X-CS-MFA-Setup": "1"}
        if RANK[member.role] < RANK[required_role(r.method, r.url.path)]:
            return 403
        if identity.needs_reauth(r.method, r.url.path, r.state.session):
            if (row.sid or "").startswith("s"):
                return 403, "OIDC", {"X-CS-Reauth": "oidc"}
            return 403, "Yeniden kimlik doğrulama gerekli", {"X-CS-Reauth": "1"}


def log_result(r, status):
    if r.url.path in PROBES or (
        200 <= status < 300 and (r.method, r.url.path) in QUIET
    ):
        return
    if (
        status == 429
        or (status == 401 and not r.state.target)
        or (status == 403 and not hasattr(r.state, "user"))
    ):
        key = f"audit:{status}:{r.state.ip}"
        if not cache.set(key, "1", nx=True, ex=60):
            return
        r.state.summary = (
            "İstek sınırı (60 sn)" if status == 429 else "Oturumsuz istek (60 sn)"
        )
        r.state.target = ""
    with db.begin() as c:
        record(c, r, status)


@app.middleware("http")
async def guard(r: Request, call_next):
    r.state.actor = "anonymous"
    r.state.target = ""
    r.state.ip = (trust_proxy and r.headers.get("x-real-ip")) or r.client.host
    inbound = r.headers.get("x-request-id", "")
    r.state.rid = (
        inbound if re.fullmatch(r"[A-Za-z0-9-]{8,64}", inbound) else str(uuid4())
    )
    r.state.logged = False
    started = time.perf_counter()
    token = ORG.set(0)
    try:
        return await guarded_request(r, call_next, started)
    except (redis.RedisError, sa.exc.OperationalError, sa.exc.TimeoutError) as exc:
        route = route_of(r)
        metrics.add(route, 503, (time.perf_counter() - started) * 1000)
        log.error(
            "Dependency unavailable",
            extra=dict(request_id=r.state.rid, route=route, error=type(exc).__name__),
        )
        return JSONResponse(
            {
                "detail": "Hizmet geçici olarak kullanılamıyor",
                "request_id": r.state.rid,
            },
            status_code=503,
            headers={"X-Request-ID": r.state.rid, "Cache-Control": "no-store"},
        )
    finally:
        ORG.reset(token)


async def guarded_request(r, call_next, started):
    try:
        code = await run_in_threadpool(prepare, r)
        message, extra = None, {}
        if isinstance(code, tuple):
            code, message, extra = code
        ORG.set(getattr(r.state, "org", 0))
        if (
            code != 429
            and r.method != "GET"
            and not hasattr(r.state, "kind")
            and (r.headers.get("origin") != origin or r.headers.get("x-csrf") != "1")
        ):
            code = 403
        res = (
            JSONResponse(
                {
                    "detail": message
                    or {
                        401: "Oturum gerekli",
                        403: "Erişim reddedildi",
                        429: "İstek sınırı aşıldı",
                    }.get(code)
                },
                status_code=code,
                headers=extra,
            )
            if code
            else await call_next(r)
        )
    except (redis.RedisError, sa.exc.OperationalError, sa.exc.TimeoutError):
        raise
    except Exception:
        log.exception(
            "Unhandled error",
            extra=dict(request_id=r.state.rid, method=r.method, route=route_of(r)),
        )
        metrics.add(route_of(r), 500, (time.perf_counter() - started) * 1000)
        await run_in_threadpool(log_result, r, 500)
        return JSONResponse(
            {"detail": "Sunucu hatası", "request_id": r.state.rid},
            status_code=500,
            headers={"X-Request-ID": r.state.rid, "Cache-Control": "no-store"},
        )
    if not r.state.logged:
        await run_in_threadpool(log_result, r, res.status_code)
    ms = (time.perf_counter() - started) * 1000
    route = route_of(r)
    metrics.add(route, res.status_code, ms)
    if r.url.path not in PROBES:
        await run_in_threadpool(
            shared_metrics.record, cache, route, res.status_code, ms
        )
    if r.url.path not in PROBES:
        log.info(
            "request",
            extra=dict(
                request_id=r.state.rid,
                method=r.method,
                route=route_of(r),
                status=res.status_code,
                ms=round(ms, 1),
                actor=r.state.actor,
            ),
        )
    res.headers["Cache-Control"] = "no-store"
    res.headers["X-Request-ID"] = r.state.rid
    res.headers["X-Content-Type-Options"] = "nosniff"
    return res


def route_of(r):
    return next(
        (item.path for item in app.routes if item.path_regex.fullmatch(r.url.path)),
        "unknown",
    )


@app.exception_handler(RequestValidationError)
async def invalid(r, exc):
    return JSONResponse({"detail": "Geçersiz alan veya parola uzunluğu"}, 422)


@app.post("/api/login")
def login(data: Credentials, r: Request, response: Response):
    r.state.target = data.name.lower()
    if login_limited("account:" + r.state.target):
        raise HTTPException(429, "İstek sınırı aşıldı")
    with db.begin() as c:
        row = c.execute(
            sa.select(u10).where(u10.c.name == r.state.target).with_for_update()
        ).first()
        try:
            ph.verify(
                row.password_hash if row else dummy, data.password.get_secret_value()
            )
        except VerifyMismatchError:
            raise HTTPException(401, "Kullanıcı adı veya parola hatalı")
        if not row or not row.active:
            raise HTTPException(401, "Kullanıcı adı veya parola hatalı")
        member = c.execute(
            sa.select(ms.c.org_id, ms.c.role)
            .where(ms.c.user_id == row.id, ms.c.active)
            .order_by(ms.c.org_id)
            .limit(1)
        ).first()
        if not member or not oidc.local_allowed(member.org_id):
            raise HTTPException(401, "Kullanıcı adı veya parola hatalı")
        ORG.set(member.org_id)
        r.state.actor = row.name
        if row.mfa_enabled:
            # Password verified; the session is created only after the
            # second factor (POST /api/login/mfa).
            r.state.summary = "Giriş: ikinci adım bekleniyor"
            record(c, r, 200)
            r.state.logged = True
            return dict(
                mfa_required=True,
                challenge=identity.start_challenge(sys.modules[__name__], row),
            )
        identity.issue_session(
            sys.modules[__name__], c, r, response, row, member.org_id, mfa=False
        )
        record(c, r, 200)
    r.state.logged = True
    return dict(
        id=row.id, name=row.name, role=member.role, active=row.active, org=member.org_id
    )


@app.get("/api/me")
def me(r: Request):
    return r.state.user


@app.post("/api/activity")
def activity(r: Request):
    token = r.cookies["sid"]
    if "." not in token:
        # Pre-upgrade sessions retain their original expiry.
        return {"ok": True}
    with db.begin() as c:
        current = now()
        sess = c.execute(
            sa.select(s10.c.deadline, s10.c.org_id).where(s10.c.digest == digest(r))
        ).first()
        if not sess:
            raise HTTPException(401, "Oturum gerekli")
        deadline = sess.deadline or int(token.split(".", 1)[0]) + LIFETIME
        idle = identity.policy_of(c, sess.org_id)[0] if sess.org_id else IDLE
        expires = min(current + idle, deadline)
        if expires <= current:
            raise HTTPException(401, "Oturum gerekli")
        result = c.execute(
            s10.update()
            .where(s10.c.digest == digest(r), s10.c.expires > current)
            .values(
                expires=sa.case(
                    (s10.c.expires < expires, expires), else_=s10.c.expires
                ),
                last_seen=current,
            )
        )
        if not result.rowcount:
            raise HTTPException(401, "Oturum gerekli")
    return {"ok": True}


@app.post("/api/logout")
def logout(r: Request, response: Response):
    with db.begin() as c:
        c.execute(s.delete().where(s.c.digest == digest(r)))
        record(c, r, 200)
    r.state.logged = True
    response.delete_cookie("sid")
    return {"ok": True}


@app.get("/api/users")
def list_users():
    with db.connect() as c:
        return [
            dict(x)
            for x in c.execute(
                sa.select(*member_public)
                .join(ms, ms.c.user_id == u.c.id)
                .where(ms.c.org_id == ORG.get(), u.c.active)
                .order_by(u.c.name)
            ).mappings()
        ]


def lock_admin(c, r):
    c.execute(sa.select(settings.c.id).with_for_update())
    if not c.scalar(
        sa.select(u.c.id)
        .join(s9, s9.c.user_id == u.c.id)
        .join(ms, sa.and_(ms.c.user_id == u.c.id, ms.c.org_id == s9.c.org_id))
        .where(
            s9.c.digest == digest(r),
            s9.c.expires > time.time(),
            s9.c.org_id == ORG.get(),
            u.c.active,
            ms.c.active,
            ms.c.role == "Admin",
        )
    ):
        raise HTTPException(403, "Yetkiniz değişti")


def add_user(c, data, org=None):
    uid = str(uuid4())
    c.execute(
        u.insert().values(
            id=uid,
            name=data.name.lower(),
            role=data.role,
            active=True,
            password_hash=ph.hash(data.password.get_secret_value()),
        )
    )
    c.execute(
        ms.insert().values(user_id=uid, org_id=org or ORG.get() or 1, role=data.role)
    )
    return uid


@app.post("/api/users")
def create(data: Create, r: Request):
    r.state.target = data.name.lower() + " / " + data.role
    try:
        with db.begin() as c:
            lock_admin(c, r)
            add_user(c, data)
            record(c, r, 200)
    except sa.exc.IntegrityError:
        raise HTTPException(409, "Kullanıcı zaten var")
    r.state.logged = True
    return {"ok": True}


@app.patch("/api/users/{uid}")
def change(uid: UUID, data: Change, r: Request):
    r.state.target = str(uid)
    with db.begin() as c:
        lock_admin(c, r)
        org = ORG.get()
        row = c.execute(
            sa.select(u.c.id, u.c.name, ms.c.role, ms.c.active)
            .join(ms, ms.c.user_id == u.c.id)
            .where(u.c.id == str(uid), ms.c.org_id == org)
            .with_for_update()
        ).first()
        if not row:
            # Users of other organizations are indistinguishable from unknown ids.
            raise HTTPException(404, "Kullanıcı bulunamadı")
        if (
            row.active
            and row.role == "Admin"
            and (not data.active or data.role != "Admin")
        ):
            if not c.scalar(
                sa.select(ms.c.user_id)
                .join(u, u.c.id == ms.c.user_id)
                .where(
                    ms.c.org_id == org,
                    ms.c.active,
                    ms.c.role == "Admin",
                    u.c.active,
                    ms.c.user_id != row.id,
                )
            ):
                raise HTTPException(409, "Son aktif yönetici korunmalıdır")
        if data.password:
            elsewhere = c.scalar(
                sa.select(sa.func.count()).where(
                    ms.c.user_id == row.id, ms.c.org_id != org
                )
            )
            if elsewhere and not r.state.user.get("platform_admin"):
                raise HTTPException(
                    403,
                    "Başka kurumlara da üye olan hesabın parolasını yalnız platform yöneticisi sıfırlayabilir",
                )
            c.execute(
                u.update()
                .where(u.c.id == row.id)
                .values(password_hash=ph.hash(data.password.get_secret_value()))
            )
        r.state.target = f"{row.name} {row.role}/{row.active} → {data.role}/{data.active} reset={bool(data.password)}"
        r.state.category = "access"
        r.state.resource = f"user:{row.id}"
        r.state.changes = dict(
            before=dict(role=row.role, active=row.active),
            after=dict(
                role=data.role,
                active=data.active,
                password="[redacted]" if data.password else None,
            ),
        )
        c.execute(
            ms.update()
            .where(ms.c.user_id == row.id, ms.c.org_id == org)
            .values(role=data.role, active=data.active)
        )
        c.execute(s.delete().where(s.c.user_id == row.id))
        record(c, r, 200)
    r.state.logged = True
    return {"ok": True}


AUDIT_COLS = (
    "id",
    "at",
    "actor",
    "action",
    "target",
    "ip",
    "status",
    "request_id",
    "category",
    "resource",
    "changes",
)


def audit_query(q=None, actor=None, category=None, status=None, start=None, end=None):
    stmt = sa.select(*(a9.c[x] for x in AUDIT_COLS)).where(a9.c.org_id == ORG.get())
    if q:
        like = (
            "%"
            + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            + "%"
        )
        stmt = stmt.where(
            sa.or_(
                sa.func.lower(a9.c.action).like(like, escape="\\"),
                sa.func.lower(a9.c.target).like(like, escape="\\"),
                sa.func.lower(a9.c.resource).like(like, escape="\\"),
            )
        )
    for col, value in (
        (a9.c.actor, actor),
        (a9.c.category, category),
        (a9.c.status, status),
    ):
        if value is not None:
            stmt = stmt.where(col == value)
    if start:
        stmt = stmt.where(a9.c.at >= start)
    if end:
        stmt = stmt.where(a9.c.at <= end)
    return stmt.order_by(a9.c.id.desc())


@app.get("/api/audit")
def history(
    before: int | None = Query(None, gt=0),
    q: str | None = Query(None, max_length=100),
    actor: str | None = Query(None, max_length=60),
    category: str | None = Query(None, max_length=30),
    status: int | None = Query(None, ge=100, le=599),
    start: datetime | None = None,
    end: datetime | None = None,
):
    stmt = audit_query(q, actor, category, status, start, end).limit(50)
    with db.connect() as c:
        return [
            dict(x)
            for x in c.execute(
                stmt.where(a9.c.id < before) if before else stmt
            ).mappings()
        ]


@app.get("/api/audit/verify")
def audit_verify_route(r: Request):
    """Admin: recompute this organization's tamper-evident audit chain."""
    from .maintenance import audit_verify

    if db.dialect.name != "postgresql":
        raise HTTPException(501, "Hash zinciri yalnız PostgreSQL'de")
    with db.connect() as c:
        out = audit_verify(c, ORG.get())
    r.state.target = "intact" if out["intact"] else f"broken at {out['broken_at']}"
    return out


@app.get("/api/audit/export")
def audit_export(
    q: str | None = Query(None, max_length=100),
    actor: str | None = Query(None, max_length=60),
    start: datetime | None = None,
    end: datetime | None = None,
):
    from fastapi.responses import Response as Raw

    from .util import csv_bytes

    with db.connect() as c:
        rows = [
            dict(x)
            for x in c.execute(
                audit_query(q, actor, None, None, start, end).limit(50000)
            ).mappings()
        ]
    return Raw(
        csv_bytes([list(AUDIT_COLS)] + [[r[k] for k in AUDIT_COLS] for r in rows]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="audit.csv"'},
    )


@app.get("/api/settings")
def config():
    with db.connect() as c:
        return {"retention_days": c.scalar(sa.select(settings.c.retention_days))}


@app.put("/api/settings")
def retention(data: Retention, r: Request):
    with db.begin() as c:
        lock_admin(c, r)
        r.state.target = str(data.retention_days)
        c.execute(settings.update().values(retention_days=data.retention_days))
        record(c, r, 200)
    r.state.logged = True
    return data


logs.register(sys.modules[__name__])
operations.register(sys.modules[__name__])


@app.get("/api/rules")
def read_rules():
    with db.connect() as c:
        row = current(c)
        return dict(version=row.version, config=Rules(**row.config).model_dump())


@app.put("/api/rules")
def change_rules(data: Rules, r: Request):
    with db.begin() as c:
        lock_admin(c, r)
        version = tenancy.next_rule_version(c)
        r.state.target = str(version)
        c.execute(versions.insert().values(version=version, config=data.model_dump()))
        record(c, r, 200)
    r.state.logged = True
    return {"version": version, "config": data}


@app.get("/api/alerts")
def list_alerts(
    before: int | None = Query(None, gt=0),
    rule: str | None = Query(None, max_length=50),
    severity: str | None = Query(None, max_length=20),
    category: str | None = Query(None, max_length=40),
    status: str | None = Query(None, max_length=20),
    q: str = Query("", max_length=200),
    min_risk: int | None = Query(None, ge=0, le=100),
    start: datetime | None = None,
    end: datetime | None = None,
    size: int = Query(50, ge=1, le=100),
):
    from .catalog import describe
    from .risk import current as risk_now
    from .schema_v8 import alerts as ax
    from .schema_v8 import cases as cx

    q_ = (
        sa.select(
            ax,
            cx.c.first_seen,
            cx.c.last_seen,
            cx.c.status,
            cx.c.groups,
            cx.c.parent,
        )
        .join(cx, cx.c.id == ax.c.id)
        .where(ax.c.rule != "manual_report")
        .order_by(ax.c.id.desc())
        .limit(size)
    )
    if any(t and not t.tzinfo for t in (start, end)):
        raise HTTPException(422, "Saat dilimli tarih aralığı gerekli")
    for col, value in (
        (ax.c.rule, rule),
        (ax.c.severity, severity),
        (ax.c.category, category),
        (cx.c.status, status),
    ):
        if value:
            q_ = q_.where(col == value)
    if q:
        q_ = q_.where(
            sa.func.lower(ax.c.group_key).contains(q.lower(), autoescape=True)
        )
    if min_risk is not None:
        q_ = q_.where(sa.func.coalesce(ax.c.risk_score, ax.c.score) >= min_risk)
    if start:
        q_ = q_.where(ax.c.occurred_at >= start)
    if end:
        q_ = q_.where(ax.c.occurred_at <= end)
    with db.connect() as c:
        items = [
            dict(x, evidence=[])
            for x in c.execute(q_.where(ax.c.id < before) if before else q_).mappings()
        ]
        index = {x["id"]: x for x in items}
        for aid, rid in c.execute(
            sa.select(links).where(links.c.alert_id.in_(list(index)))
        ):
            index[aid]["evidence"].append(rid)
        for x in items:
            for field in ("first_seen", "last_seen", "occurred_at", "detected_at"):
                if x[field] and not x[field].tzinfo:
                    x[field] = x[field].replace(tzinfo=timezone.utc)
            x.update(describe(x["rule"]))
            x["incident"] = x["parent"] or x["id"]
            x["risk_now"] = risk_now(x)
        return items


reports.register(sys.modules[__name__])
incidents.register(sys.modules[__name__])
intel.register(sys.modules[__name__])
stix.register(sys.modules[__name__])

risk_history.register(sys.modules[__name__])
response.register(sys.modules[__name__])
soc.register(sys.modules[__name__])
org_routes.register(sys.modules[__name__])
asset_routes.register(sys.modules[__name__])
hunt.register(sys.modules[__name__])
custom_rules.register(sys.modules[__name__])
investigation.register(sys.modules[__name__])
notify.register(sys.modules[__name__])
playbooks.register(sys.modules[__name__])
logging.getLogger("cybershield.api").debug("routes registered")
compliance.register(sys.modules[__name__])
oidc.register(sys.modules[__name__])
audit_bundle.register(sys.modules[__name__])
identity.register(sys.modules[__name__])
queue_routes.register(sys.modules[__name__])
queue_routes.register_rollups(sys.modules[__name__])
correlation.register(sys.modules[__name__])
connectors.register(sys.modules[__name__])
governance.register(sys.modules[__name__])

from .recovery import codes
from .factor import factors, code_at
import hmac
import base64
from .schema_v5 import cases
from .detection import Rules, current, versions, alerts, links
import os
import sys
from . import logs, operations, reports
import secrets
import time
from datetime import datetime, timezone
from hashlib import sha256
from typing import Literal
from uuid import uuid4, UUID

import redis
import sqlalchemy as sa
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import FastAPI, Request, Response, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from starlette.concurrency import run_in_threadpool

from .db import connect
from .schema_v1 import users as u, sessions as s, audit as a, settings

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
db = connect()
cache = redis.Redis(host="redis", socket_timeout=2, socket_connect_timeout=2)
ph = PasswordHasher()
dummy = ph.hash(secrets.token_hex())
origin = os.getenv("ORIGIN", "http://localhost:8080")
Role = Literal["Admin", "Analyst", "Viewer"]
public = (u.c.id, u.c.name, u.c.role, u.c.active)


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


class Change(Input):
    role: Role
    active: bool
    password: SecretStr | None = Field(default=None, min_length=12, max_length=128)


class Retention(Input):
    retention_days: int = Field(ge=1, le=3650)


def record(c, r, status):
    route = next(
        (item.path for item in app.routes if item.path_regex.fullmatch(r.url.path)),
        "unknown",
    )
    c.execute(
        a.insert().values(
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


def login_limited(key):
    # Only the first attempt sets the deadline, including under concurrency.
    return cache.pipeline().incr(key).expire(key, 60, nx=True).execute()[0] > 10


def prepare(r):
    if (
        cache.pipeline()
        .incr(key := "api:" + r.state.ip)
        .expire(key, 60, nx=True)
        .execute()[0]
        > 240
    ):
        return 429
    if r.url.path == "/api/login":
        key = "login:" + r.state.ip
        if login_limited(key):
            return 429
        return
    with db.connect() as c:
        if (
            r.url.path == "/api/ingest"
            and r.method == "POST"
            and r.headers.get("authorization", "").startswith("Bearer ")
        ):
            return logs.authorize(c, r)
        row = (
            c.execute(
                sa.select(*public)
                .join(s)
                .where(s.c.digest == digest(r), s.c.expires > now(), u.c.active)
            )
            .mappings()
            .first()
        )
        if not row:
            return 401
        r.state.user = dict(row)
        r.state.actor = row.name
        if r.url.path.startswith("/api/incidents/") and (
            r.method == "GET" or row.role in ("Admin", "Analyst")
        ):
            return
        if (
            r.url.path
            not in (
                "/api/health",
                "/api/totp",
                "/api/totp/renew",
                "/api/me",
                "/api/logout",
                "/api/activity",
                "/api/logs",
                "/api/alerts",
                "/api/dashboard",
                "/api/insights",
                "/api/reports",
                "/api/read",
            )
            and row.role != "Admin"
        ):
            return 403


def log_result(r, status):
    if 200 <= status < 300 and (r.method, r.url.path) in {
        ("GET", "/api/me"),
        ("POST", "/api/activity"),
    }:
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
    r.state.ip = r.headers.get("x-real-ip") or r.client.host
    r.state.rid = str(uuid4())
    r.state.logged = False
    try:
        code = await run_in_threadpool(prepare, r)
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
                    "detail": {
                        401: "Oturum gerekli",
                        403: "Erişim reddedildi",
                        429: "İstek sınırı aşıldı",
                    }.get(code)
                },
                status_code=code,
            )
            if code
            else await call_next(r)
        )
    except Exception:
        await run_in_threadpool(log_result, r, 500)
        raise
    if not r.state.logged:
        await run_in_threadpool(log_result, r, res.status_code)
    res.headers["Cache-Control"] = "no-store"
    return res


@app.exception_handler(RequestValidationError)
async def invalid(r, exc):
    return JSONResponse({"detail": "Geçersiz alan veya parola uzunluğu"}, 422)


class Login(Credentials):
    otp: str = Field(default="", max_length=32)


class Setup(Input):
    password: SecretStr
    otp: str = Field(default="", max_length=32)


@app.post("/api/totp")
def setup(data: Setup, r: Request):
    uid = r.state.user["id"]
    if login_limited("setup:" + uid):
        raise HTTPException(429, "Bekleyin")
    with db.begin() as c:
        row = c.execute(sa.select(u).where(u.c.id == uid).with_for_update()).one()
        try:
            ph.verify(row.password_hash, data.password.get_secret_value())
        except VerifyMismatchError:
            raise HTTPException(403, "Parola hatalı")
        if c.scalar(sa.select(factors.c.uid).where(factors.c.uid == uid)):
            raise HTTPException(409, "TOTP zaten açık")
        key = "setup:" + digest(r)
        if not data.otp:
            seed = base64.b32encode(secrets.token_bytes(20)).decode()
            cache.set(key, seed, ex=300)
            return {"seed": seed}
        seed = cache.get(key)
        step = int(time.time()) // 30
        if not seed or not hmac.compare_digest(
            code_at(seed, step).encode(), data.otp.encode()
        ):
            raise HTTPException(403, "Kod geçersiz")
        c.execute(factors.insert().values(uid=uid, seed=seed.decode(), last=step))
        c.execute(s.delete().where(s.c.user_id == uid, s.c.digest != digest(r)))
        cache.delete(key)
        return issue_codes(c, uid)


def issue_codes(c, uid):
    raw = [secrets.token_hex(16) for _ in range(8)]
    c.execute(codes.delete().where(codes.c.uid == uid))
    c.execute(
        codes.insert(),
        [{"uid": uid, "digest": sha256(x.encode()).hexdigest()} for x in raw],
    )
    return JSONResponse(
        {"enabled": True, "codes": raw}, headers={"Cache-Control": "no-store"}
    )


@app.post("/api/totp/renew")
def renew(data: Setup, r: Request):
    uid = r.state.user["id"]
    if login_limited("setup:" + uid):
        raise HTTPException(429, "Bekleyin")
    with db.begin() as c:
        row = c.execute(sa.select(u).where(u.c.id == uid).with_for_update()).one()
        f = c.execute(sa.select(factors).where(factors.c.uid == uid)).first()
        try:
            ph.verify(row.password_hash, data.password.get_secret_value())
        except VerifyMismatchError:
            raise HTTPException(403, "Parola hatalı")
        step = int(time.time()) // 30
        if (
            not f
            or step <= f.last
            or not hmac.compare_digest(
                code_at(f.seed, step).encode(), data.otp.encode()
            )
        ):
            raise HTTPException(403, "Yeni TOTP kodu gerekli")
        c.execute(factors.update().where(factors.c.uid == uid).values(last=step))
        return issue_codes(c, uid)


def reset_factor(c, name):
    uid = c.scalar(sa.select(u.c.id).where(u.c.name == name).with_for_update())
    if not uid or not c.execute(factors.delete().where(factors.c.uid == uid)).rowcount:
        raise HTTPException(404, "Etkin TOTP bulunamadı")
    c.execute(s.delete().where(s.c.user_id == uid))


@app.post("/api/totp/reset")
def reset(data: Credentials, r: Request):
    r.state.target = data.name.lower()
    if login_limited("reset:" + r.state.user["id"]):
        raise HTTPException(429, "Bekleyin")
    with db.begin() as c:
        lock_admin(c, r)
        try:
            ph.verify(
                c.scalar(
                    sa.select(u.c.password_hash).where(u.c.id == r.state.user["id"])
                ),
                data.password.get_secret_value(),
            )
        except VerifyMismatchError:
            raise HTTPException(403, "Yönetici parolası hatalı")
        reset_factor(c, r.state.target)
        record(c, r, 200)
    r.state.logged = True
    return {"enabled": False}


@app.post("/api/login")
def login(data: Login, r: Request, response: Response):
    r.state.target = data.name.lower()
    if login_limited("account:" + r.state.target):
        raise HTTPException(429, "İstek sınırı aşıldı")
    with db.begin() as c:
        row = c.execute(
            sa.select(u).where(u.c.name == r.state.target).with_for_update()
        ).first()
        try:
            ph.verify(
                row.password_hash if row else dummy, data.password.get_secret_value()
            )
        except VerifyMismatchError:
            raise HTTPException(401, "Kullanıcı adı veya parola hatalı")
        if not row or not row.active:
            raise HTTPException(401, "Kullanıcı adı veya parola hatalı")
        factor = c.execute(sa.select(factors).where(factors.c.uid == row.id)).first()
        if factor and len(data.otp) == 32:
            used = c.execute(
                codes.delete().where(
                    codes.c.uid == row.id,
                    codes.c.digest == sha256(data.otp.encode()).hexdigest(),
                )
            )
            if used.rowcount != 1:
                raise HTTPException(401, "Kurtarma kodu geçersiz")
            c.execute(s.delete().where(s.c.user_id == row.id))
        elif factor:
            step = int(time.time()) // 30
            if step <= factor.last or not hmac.compare_digest(
                code_at(factor.seed, step).encode(), data.otp.encode()
            ):
                raise HTTPException(401, "TOTP kodunu kontrol edin")
            c.execute(factors.update().where(factors.c.uid == row.id).values(last=step))
        started = now()
        # The stored digest binds the issue time to the random secret.
        token = f"{started}.{secrets.token_urlsafe(32)}"
        c.execute(
            s.delete().where(
                sa.or_(s.c.expires <= time.time(), s.c.digest == digest(r))
            )
        )
        c.execute(
            s.insert().values(
                digest=sha256(token.encode()).hexdigest(),
                user_id=row.id,
                expires=started + IDLE,
            )
        )
        r.state.actor = row.name
        record(c, r, 200)
    r.state.logged = True
    response.set_cookie(
        "sid",
        token,
        max_age=LIFETIME,
        httponly=True,
        secure=origin.startswith("https://"),
        samesite="strict",
    )
    return {col.name: getattr(row, col.name) for col in public}


@app.get("/api/me")
def me(r: Request):
    return r.state.user


@app.post("/api/activity")
def activity(r: Request):
    token = r.cookies["sid"]
    if "." not in token:
        # Pre-upgrade sessions retain their original expiry.
        return {"ok": True}
    deadline = int(token.split(".", 1)[0]) + LIFETIME
    with db.begin() as c:
        current = now()
        expires = min(current + IDLE, deadline)
        if expires <= current:
            raise HTTPException(401, "Oturum gerekli")
        result = c.execute(
            s.update()
            .where(s.c.digest == digest(r), s.c.expires > current)
            .values(
                expires=sa.case((s.c.expires < expires, expires), else_=s.c.expires)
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
            dict(x) for x in c.execute(sa.select(*public).order_by(u.c.name)).mappings()
        ]


def lock_admin(c, r):
    c.execute(sa.select(settings.c.id).with_for_update())
    if not c.scalar(
        sa.select(u.c.id)
        .join(s)
        .where(
            s.c.digest == digest(r),
            s.c.expires > time.time(),
            u.c.active,
            u.c.role == "Admin",
        )
    ):
        raise HTTPException(403, "Yetkiniz değişti")


def add_user(c, data):
    c.execute(
        u.insert().values(
            id=str(uuid4()),
            name=data.name.lower(),
            role=data.role,
            active=True,
            password_hash=ph.hash(data.password.get_secret_value()),
        )
    )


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
        row = c.execute(
            sa.select(u).where(u.c.id == str(uid)).with_for_update()
        ).first()
        if not row:
            raise HTTPException(404, "Kullanıcı bulunamadı")
        if (
            row.active
            and row.role == "Admin"
            and (not data.active or data.role != "Admin")
        ):
            if not c.scalar(
                sa.select(u.c.id).where(
                    u.c.active, u.c.role == "Admin", u.c.id != row.id
                )
            ):
                raise HTTPException(409, "Son aktif yönetici korunmalıdır")
        values = dict(role=data.role, active=data.active)
        if data.password:
            values["password_hash"] = ph.hash(data.password.get_secret_value())
        r.state.target = f"{row.name} {row.role}/{row.active} → {data.role}/{data.active} reset={bool(data.password)}"
        c.execute(u.update().where(u.c.id == row.id).values(**values))
        c.execute(s.delete().where(s.c.user_id == row.id))
        record(c, r, 200)
    r.state.logged = True
    return {"ok": True}


@app.get("/api/audit")
def history(before: int | None = Query(None, gt=0)):
    q = sa.select(a).order_by(a.c.id.desc()).limit(50)
    with db.connect() as c:
        return [
            dict(x)
            for x in c.execute(q.where(a.c.id < before) if before else q).mappings()
        ]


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
        return dict(current(c)._mapping)


@app.put("/api/rules")
def change_rules(data: Rules, r: Request):
    with db.begin() as c:
        lock_admin(c, r)
        version = current(c).version + 1
        r.state.target = str(version)
        c.execute(versions.insert().values(version=version, config=data.model_dump()))
        record(c, r, 200)
    r.state.logged = True
    return {"version": version, "config": data}


@app.get("/api/alerts")
def list_alerts(before: int | None = Query(None, gt=0)):
    q = (
        sa.select(
            alerts,
            cases.c.first_seen,
            cases.c.last_seen,
            cases.c.status,
            cases.c.groups,
        )
        .join(cases)
        .order_by(alerts.c.id.desc())
        .limit(50)
    )
    with db.connect() as c:
        items = [
            dict(x, evidence=[])
            for x in c.execute(
                q.where(alerts.c.id < before) if before else q
            ).mappings()
        ]
        index = {x["id"]: x for x in items}
        for aid, rid in c.execute(
            sa.select(links).where(links.c.alert_id.in_(list(index)))
        ):
            index[aid]["evidence"].append(rid)
        for x in items:
            for field in ("first_seen", "last_seen"):
                if not x[field].tzinfo:
                    x[field] = x[field].replace(tzinfo=timezone.utc)
            if not x["occurred_at"].tzinfo:
                x["occurred_at"] = x["occurred_at"].replace(tzinfo=timezone.utc)
        return items


reports.register(sys.modules[__name__])

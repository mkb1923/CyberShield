"""Organizations, memberships, log sources and webhook ingestion (V9)."""

import json
import secrets
from datetime import datetime, timedelta, timezone
from hashlib import sha256

import sqlalchemy as sa
from fastapi import HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from .schema_v9 import (
    keys as keys9,
)
from .schema_v9 import (
    log_sources,
)
from .schema_v9 import (
    memberships as ms,
)
from .schema_v9 import (
    organizations as orgs,
)
from .schema_v9 import (
    users as u9,
)
from .tenancy import ORG, create_org

KEY_DAYS = 90
ROTATION_GRACE = timedelta(hours=1)
STALE = timedelta(hours=24)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class OrgIn(Strict):
    name: str = Field(min_length=2, max_length=100)


class Switch(Strict):
    org: int = Field(gt=0)


class MemberIn(Strict):
    name: str = Field(min_length=3, max_length=50)
    role: str = Field(pattern="^(Viewer|Analyst|Admin)$")


class SourceIn(Strict):
    name: str = Field(min_length=2, max_length=100, pattern=r"^[\w .:@/-]+$")
    kind: str = Field(
        pattern="^(linux|windows|nginx|json|syslog|csv|apache|auditd|firewall|vpn|cloudtrail|gcp_audit|app_auth)$"
    )
    description: str = Field("", max_length=300)


def issue_key(c, kind, source, name, actor):
    token = secrets.token_urlsafe(32)
    digest = sha256(token.encode()).hexdigest()
    c.execute(
        keys9.insert().values(
            digest=digest,
            kind=kind,
            expires=datetime.now(timezone.utc) + timedelta(days=KEY_DAYS),
            org_id=ORG.get(),
            source=source,
            name=name,
            created_by=actor,
        )
    )
    return token, digest


def source_health(row, now):
    if row["disabled"]:
        return "disabled"
    if not row["last_seen"]:
        return "waiting"
    last = row["last_seen"]
    if not last.tzinfo:
        last = last.replace(tzinfo=timezone.utc)
    return "ok" if now - last <= STALE else "stale"


def register(m):
    def require_platform(req):
        if not req.state.user.get("platform_admin"):
            raise HTTPException(403, "Platform yöneticisi gerekli")

    @m.app.get("/api/orgs")
    def my_orgs(req: Request):
        with m.db.connect() as c:
            rows = c.execute(
                sa.select(orgs.c.id, orgs.c.name, orgs.c.demo, ms.c.role)
                .join(ms, ms.c.org_id == orgs.c.id)
                .where(ms.c.user_id == req.state.user["id"], ms.c.active)
                .order_by(orgs.c.id)
            ).mappings()
            return dict(
                current=ORG.get(),
                platform_admin=req.state.user.get("platform_admin", False),
                items=[dict(x) for x in rows],
            )

    @m.app.post("/api/orgs/switch")
    def switch(data: Switch, req: Request, response: Response):
        if (req.state.session["sid"] or "").startswith("s") or not m.oidc.local_allowed(
            data.org
        ):
            raise HTTPException(403, "OIDC")
        with m.db.begin() as c:
            role = c.scalar(
                sa.select(ms.c.role).where(
                    ms.c.user_id == req.state.user["id"],
                    ms.c.org_id == data.org,
                    ms.c.active,
                )
            )
            if not role:
                # Same answer for "does not exist" and "not a member".
                raise HTTPException(404, "Kurum bulunamadı")
            from .schema_v10 import sessions as s9

            # A new session token on every context change (session fixation
            # defence). The issue-time prefix is kept, so the absolute
            # session lifetime is not extended by switching.
            old = req.cookies.get("sid", "")
            started = old.split(".", 1)[0] if "." in old else str(m.now())
            token = f"{started}.{secrets.token_urlsafe(32)}"
            deadline = (
                c.scalar(sa.select(s9.c.deadline).where(s9.c.digest == m.digest(req)))
                or int(started) + m.LIFETIME
            )
            if not c.execute(
                s9.update()
                .where(s9.c.digest == m.digest(req))
                .values(org_id=data.org, digest=sha256(token.encode()).hexdigest())
            ).rowcount:
                raise HTTPException(401, "Oturum gerekli")
            ORG.set(data.org)
            req.state.target = f"org {data.org}"
            req.state.category = "access"
            m.record(c, req, 200)
        req.state.logged = True
        response.set_cookie(
            "sid",
            token,
            max_age=max(0, deadline - m.now()),
            httponly=True,
            secure=m.origin.startswith("https://"),
            samesite="strict",
        )
        return dict(org=data.org, role=role)

    @m.app.post("/api/orgs")
    def new_org(data: OrgIn, req: Request):
        require_platform(req)
        try:
            with m.db.begin() as c:
                org = create_org(c, data.name)
                c.execute(
                    ms.insert().values(
                        user_id=req.state.user["id"], org_id=org, role="Admin"
                    )
                )
                req.state.target = f"org {org} {data.name}"
                req.state.category = "access"
                m.record(c, req, 200)
        except sa.exc.IntegrityError:
            raise HTTPException(409, "Bu adla bir kurum var")
        req.state.logged = True
        return dict(id=org, name=data.name)

    @m.app.post("/api/orgs/{org}/members")
    def add_member(org: int, data: MemberIn, req: Request):
        """Platform admins grant an existing account access to an organization."""
        require_platform(req)
        with m.db.begin() as c:
            if not c.scalar(sa.select(orgs.c.id).where(orgs.c.id == org)):
                raise HTTPException(404, "Kurum bulunamadı")
            uid = c.scalar(
                sa.select(u9.c.id).where(u9.c.name == data.name.lower(), u9.c.active)
            )
            if not uid:
                raise HTTPException(404, "Kullanıcı bulunamadı")
            if c.scalar(
                sa.select(ms.c.role).where(ms.c.user_id == uid, ms.c.org_id == org)
            ):
                c.execute(
                    ms.update()
                    .where(ms.c.user_id == uid, ms.c.org_id == org)
                    .values(role=data.role, active=True)
                )
            else:
                c.execute(ms.insert().values(user_id=uid, org_id=org, role=data.role))
            req.state.target = f"{data.name} → org {org} {data.role}"
            req.state.category = "access"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    # ---- Log sources -----------------------------------------------------

    @m.app.get("/api/sources")
    def sources():
        now = datetime.now(timezone.utc)
        with m.db.connect() as c:
            items = [
                dict(x)
                for x in c.execute(
                    sa.select(log_sources).order_by(log_sources.c.name)
                ).mappings()
            ]
            keys = c.execute(
                sa.select(keys9.c.source, sa.func.count())
                .where(
                    keys9.c.org_id == ORG.get(),
                    keys9.c.revoked.is_(None),
                    keys9.c.expires > now,
                    keys9.c.source.is_not(None),
                )
                .group_by(keys9.c.source)
            ).all()
            failed = c.execute(
                sa.text(
                    "SELECT source, count(*) FROM ingestion_batches "
                    "WHERE state = 'failed' AND source IS NOT NULL GROUP BY source"
                )
            ).all()
        active, failures = dict(keys), dict(failed)
        for x in items:
            x["health"] = source_health(x, now)
            x["active_keys"] = active.get(x["id"], 0)
            x["failed_batches"] = failures.get(x["id"], 0)
        return items

    @m.app.post("/api/sources")
    def create_source(data: SourceIn, req: Request):
        try:
            with m.db.begin() as c:
                m.lock_admin(c, req)
                sid = c.execute(
                    log_sources.insert()
                    .values(
                        name=data.name,
                        kind=data.kind,
                        description=data.description,
                        created_by=req.state.actor,
                    )
                    .returning(log_sources.c.id)
                ).scalar()
                token, digest = issue_key(c, data.kind, sid, data.name, req.state.actor)
                req.state.target = f"source {sid} {data.name} key {digest[:12]}"
                req.state.category = "ingestion"
                m.record(c, req, 200)
        except sa.exc.IntegrityError:
            raise HTTPException(409, "Bu adla bir kaynak var")
        req.state.logged = True
        return dict(id=sid, token=token, key=digest)

    @m.app.post("/api/sources/{sid}/rotate")
    def rotate(sid: int, req: Request):
        """Issue a new key; previous keys stay valid for a one-hour grace period."""
        now = datetime.now(timezone.utc)
        with m.db.begin() as c:
            m.lock_admin(c, req)
            src = c.execute(
                sa.select(log_sources).where(log_sources.c.id == sid)
            ).first()
            if not src:
                raise HTTPException(404, "Kaynak bulunamadı")
            c.execute(
                keys9.update()
                .where(
                    keys9.c.org_id == ORG.get(),
                    keys9.c.source == sid,
                    keys9.c.revoked.is_(None),
                    keys9.c.expires > now + ROTATION_GRACE,
                )
                .values(expires=now + ROTATION_GRACE)
            )
            token, digest = issue_key(c, src.kind, sid, src.name, req.state.actor)
            req.state.target = f"source {sid} rotated → {digest[:12]}"
            req.state.category = "ingestion"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(token=token, key=digest, grace_minutes=60)

    @m.app.post("/api/sources/{sid}/disable")
    def disable(sid: int, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if not c.execute(
                log_sources.update()
                .where(log_sources.c.id == sid)
                .values(disabled=sa.not_(log_sources.c.disabled))
            ).rowcount:
                raise HTTPException(404, "Kaynak bulunamadı")
            req.state.target = f"source {sid} toggled"
            req.state.category = "ingestion"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    # ---- Generic webhook ingestion -------------------------------------

    @m.app.post("/api/ingest/webhook", status_code=202)
    async def webhook(req: Request):
        """JSON object or array of objects, authenticated with a json/webhook key."""
        if getattr(req.state, "kind", None) != "json":
            raise HTTPException(403, "JSON kaynak anahtarı gerekli")
        body = bytearray()
        async for chunk in req.stream():
            if len(body) + len(chunk) > 1048576:
                raise HTTPException(413, "En fazla 1 MiB")
            body.extend(chunk)
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(422, "Geçersiz JSON")
        items = data if isinstance(data, list) else [data]
        if (
            not items
            or len(items) > 5000
            or not all(isinstance(x, dict) for x in items)
        ):
            raise HTTPException(422, "1–5000 JSON nesnesi gönderin")
        lines = [json.dumps(x, ensure_ascii=False) for x in items]
        if any(len(x) > 65536 for x in lines):
            raise HTTPException(413, "Olay başına en fazla 65536 karakter")
        key = req.headers.get("idempotency-key") or None
        try:
            return await run_in_threadpool(
                m.save_batch, req, "json", "UTC", None, lines, key
            )
        except sa.exc.IntegrityError:
            return await run_in_threadpool(
                m.save_batch, req, "json", "UTC", None, lines, key
            )

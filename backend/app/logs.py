from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from typing import Literal
from uuid import uuid4
from hashlib import sha256
from ipaddress import ip_address
import secrets
import sqlalchemy as sa
from fastapi import Request, HTTPException, Query
from starlette.concurrency import run_in_threadpool
from .schema_v3 import b, r, e, keys

Kind = Literal["linux", "windows", "nginx", "json"]


def reject_record(status, reason, detail):
    raise HTTPException(status, detail, headers={"X-Ingest-Rejection": reason})


def authorize(c, req):
    token = req.headers["authorization"].removeprefix("Bearer ")
    digest = sha256(token.encode()).hexdigest()
    kind = c.scalar(
        sa.select(keys.c.kind).where(
            keys.c.digest == digest,
            keys.c.revoked.is_(None),
            keys.c.expires > datetime.now(timezone.utc),
        )
    )
    if not kind:
        return 401
    req.state.kind = kind
    req.state.actor = "key:" + digest[:12]


def register(m):
    @m.app.post("/api/keys")
    def create_key(kind: Kind, req: Request):
        token = secrets.token_urlsafe(32)
        digest = sha256(token.encode()).hexdigest()
        with m.db.begin() as c:
            m.lock_admin(c, req)
            c.execute(
                keys.insert().values(
                    digest=digest,
                    kind=kind,
                    expires=datetime.now(timezone.utc) + timedelta(days=30),
                )
            )
            req.state.target = digest
            m.record(c, req, 200)
        req.state.logged = True
        return dict(token=token, id=digest)

    @m.app.delete("/api/keys/{key_id}")
    def revoke(key_id: str, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if not c.execute(
                keys.update()
                .where(keys.c.digest == key_id)
                .values(revoked=datetime.now(timezone.utc))
            ).rowcount:
                raise HTTPException(404, "Anahtar bulunamadı")
            req.state.target = key_id
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    def save(req, kind, zone, reference, lines):
        now = datetime.now(timezone.utc)
        uid = str(uuid4())
        with m.db.begin() as c:
            c.execute(
                b.insert().values(
                    id=uid,
                    kind=kind,
                    zone=zone,
                    reference=reference or now,
                    received=now,
                    total=len(lines),
                    due=now,
                )
            )
            c.execute(
                r.insert(),
                [dict(batch=uid, line=i, raw=line) for i, line in enumerate(lines, 1)],
            )
            req.state.target = uid
            m.record(c, req, 202)
        req.state.logged = True
        return dict(id=uid, total=len(lines))

    @m.app.post("/api/ingest", status_code=202)
    async def ingest(
        req: Request, kind: Kind, zone: str = "UTC", reference: datetime | None = None
    ):
        if getattr(req.state, "kind", kind) != kind:
            raise HTTPException(403, "Kaynak uyumsuz")
        try:
            tz = ZoneInfo(zone)
            if reference:
                if not reference.tzinfo:
                    reference = reference.replace(tzinfo=tz)
                reference = reference.astimezone(timezone.utc)
            body = bytearray()
            async for chunk in req.stream():
                if len(body) + len(chunk) > 1048576:
                    raise HTTPException(413, "En fazla 1 MiB")
                body.extend(chunk)
            lines = body.decode("utf-8-sig").splitlines()
        except UnicodeDecodeError:
            reject_record(422, "invalid_utf8", "İçerik UTF-8 değil")
        except (ValueError, ZoneInfoNotFoundError, OverflowError):
            raise HTTPException(422, "Tarih veya saat dilimi geçersiz")
        if len(lines) > 5000:
            raise HTTPException(413, "En fazla 5000 satır")
        if not lines or any(not line.strip() for line in lines):
            reject_record(422, "empty_line", "Boş satır")
        if any("\x00" in line for line in lines):
            reject_record(422, "null_byte", "NUL karakteri geçersiz")
        if any(len(line) > 65536 for line in lines):
            reject_record(413, "line_too_long", "Satır başına en fazla 65536 karakter")
        return await run_in_threadpool(save, req, kind, zone, reference, lines)

    @m.app.get("/api/logs")
    def logs(
        kind: Kind | None = None,
        q: str = Query("", max_length=200),
        batch: str = "",
        ip: str = "",
        account: str = "",
        action: str = "",
        outcome: str = "",
        start: datetime | None = None,
        end: datetime | None = None,
        status: Literal["parsed", "error", "pending", "failed"] | None = None,
        before: int | None = None,
    ):
        query = sa.select(r, b.c.kind, b.c.state, b.c.received, e).select_from(
            r.join(b).outerjoin(e)
        )
        if q:
            query = query.where(
                sa.func.lower(r.c.raw).contains(q.lower(), autoescape=True)
            )
        if ip:
            try:
                ip = str(ip_address(ip))
            except ValueError:
                raise HTTPException(422, "Geçersiz IP")
        for col, value in [
            (b.c.kind, kind),
            (r.c.batch, batch),
            (e.c.src_ip, ip),
            (e.c.account, account),
            (e.c.action, action),
            (e.c.outcome, outcome),
        ]:
            if value:
                if col is e.c.src_ip and m.db.dialect.name == "postgresql":
                    query = query.where(col == sa.cast(value, col.type))
                else:
                    query = query.where(col == value)
        if status:
            query = query.where(
                dict(
                    parsed=e.c.raw_id.is_not(None),
                    error=r.c.error.is_not(None),
                    pending=b.c.state == "queued",
                    failed=b.c.state == "failed",
                )[status]
            )
        if before is not None:
            query = query.where(r.c.id < before)
        if start or end:
            if any(t and not t.tzinfo for t in (start, end)) or (
                start and end and start > end
            ):
                raise HTTPException(422, "Saat dilimli tarih aralığı gerekli")
            if start:
                query = query.where(e.c.occurred_at >= start.astimezone(timezone.utc))
            if end:
                query = query.where(e.c.occurred_at <= end.astimezone(timezone.utc))
        with m.db.connect() as c:
            rows = [
                dict(row)
                for row in c.execute(query.order_by(r.c.id.desc()).limit(51)).mappings()
            ]
            for row in rows:
                for field in ("occurred_at", "received"):
                    if row[field] and row[field].tzinfo is None:
                        row[field] = row[field].replace(tzinfo=timezone.utc)
                if row["src_ip"]:
                    row["src_ip"] = str(row["src_ip"])
            return dict(
                items=rows[:50], before=rows[49]["id"] if len(rows) > 50 else None
            )

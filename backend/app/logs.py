import os
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from typing import Literal
from uuid import uuid4
from hashlib import sha256
from ipaddress import ip_address
import re
import secrets
import sqlalchemy as sa
from fastapi import Request, HTTPException, Query
from starlette.concurrency import run_in_threadpool
from .db import insert_rows
from .schema_v3 import b, r, e
from .schema_v9 import keys as keys9
from .tenancy import ORG

QUEUE_LIMIT = int(os.getenv("CS_QUEUE_LIMIT", "1000"))  # batches per org

Kind = Literal[
    "linux",
    "windows",
    "nginx",
    "json",
    "syslog",
    "csv",
    "apache",
    "auditd",
    "firewall",
    "vpn",
    "cloudtrail",
    "gcp_audit",
    "app_auth",
]
CSV_FIELDS = (
    "timestamp",
    "occurred_at",
    "action",
    "outcome",
    "src_ip",
    "ip",
    "account",
    "host",
)


def authorize(c, req):
    token = req.headers["authorization"].removeprefix("Bearer ")
    digest = sha256(token.encode()).hexdigest()
    from .schema_v9 import keys as keys9, log_sources
    from .tenancy import use

    row = c.execute(
        sa.select(keys9.c.kind, keys9.c.org_id, keys9.c.source).where(
            keys9.c.digest == digest,
            keys9.c.revoked.is_(None),
            keys9.c.expires > datetime.now(timezone.utc),
        )
    ).first()
    if not row:
        return 401
    if row.source:
        use(c, row.org_id)
        if c.scalar(
            sa.select(log_sources.c.disabled).where(log_sources.c.id == row.source)
        ):
            return 403
    req.state.kind = row.kind
    req.state.org = row.org_id
    req.state.source = row.source
    req.state.actor = "key:" + digest[:12]
    req.state.key_digest = digest


def csv_to_json(lines):
    """CSV import: the header names the columns; rows become JSON events."""
    import csv as _csv
    import json as _json

    reader = _csv.DictReader(lines)
    if not reader.fieldnames or not {"action"} <= {
        f.strip().lower() for f in reader.fieldnames
    }:
        raise HTTPException(
            422, "CSV başlığında en az 'action' ve 'timestamp' sütunları olmalı"
        )
    out = []
    for row in reader:
        clean = {
            (k or "").strip().lower()[:60]: (v or "").strip()[:2000]
            for k, v in row.items()
            if k and v not in (None, "")
        }
        out.append(_json.dumps(clean, ensure_ascii=False))
    if not out:
        raise HTTPException(422, "CSV satırı yok")
    return out


def register(m):
    @m.app.post("/api/keys")
    def create_key(kind: Kind, req: Request):
        token = secrets.token_urlsafe(32)
        digest = sha256(token.encode()).hexdigest()
        with m.db.begin() as c:
            m.lock_admin(c, req)
            c.execute(
                keys9.insert().values(
                    digest=digest,
                    kind=kind,
                    expires=datetime.now(timezone.utc) + timedelta(days=30),
                    org_id=ORG.get(),
                    created_by=req.state.actor,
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
                keys9.update()
                .where(keys9.c.digest == key_id, keys9.c.org_id == ORG.get())
                .values(revoked=datetime.now(timezone.utc))
            ).rowcount:
                raise HTTPException(404, "Anahtar bulunamadı")
            req.state.target = key_id
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    def save(req, kind, zone, reference, lines, key=None):
        from .schema_v9 import batches, log_sources

        now = datetime.now(timezone.utc)
        uid = str(uuid4())
        if key:
            with m.db.connect() as c:
                old = c.execute(
                    sa.select(batches.c.id, batches.c.total).where(
                        batches.c.idempotency == key
                    )
                ).first()
            if old:
                req.state.target = old.id + " (tekrar)"
                return dict(id=old.id, total=old.total, duplicate=True)
        with m.db.begin() as c:
            # Backpressure: bound the organization's unprocessed backlog.
            backlog = c.scalar(
                sa.select(sa.func.count()).where(
                    batches.c.state.in_(("queued", "processing"))
                )
            )
            if backlog >= QUEUE_LIMIT:
                raise HTTPException(
                    503,
                    "Kuyruk dolu; lütfen daha sonra yeniden deneyin",
                    headers={"Retry-After": "30"},
                )
            c.execute(
                batches.insert().values(
                    id=uid,
                    kind=kind,
                    zone=zone,
                    reference=reference or now,
                    received=now,
                    total=len(lines),
                    due=now,
                    idempotency=key,
                    errors=0,
                    state="queued",
                    attempts=0,
                    source=getattr(req.state, "source", None),
                )
            )
            if getattr(req.state, "source", None):
                c.execute(
                    log_sources.update()
                    .where(log_sources.c.id == req.state.source)
                    .values(last_seen=now, events=log_sources.c.events + len(lines))
                )
            insert_rows(
                c,
                r.insert(),
                [dict(batch=uid, line=i, raw=line) for i, line in enumerate(lines, 1)],
            )
            req.state.target = uid
            m.record(c, req, 202)
        req.state.logged = True
        return dict(id=uid, total=len(lines))

    m.save_batch = save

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
            if not lines or "\x00" in "".join(lines):
                raise ValueError
            if len(lines) > 5000 or any(len(x) > 65536 for x in lines):
                raise HTTPException(
                    413, "En fazla 5000 satır ve satır başına 65536 karakter"
                )
        except (ValueError, ZoneInfoNotFoundError, OverflowError):
            raise HTTPException(422, "UTF-8 içerik, tarih veya saat dilimi geçersiz")
        from .connectors import verify_signature

        verify_signature(req, bytes(body), m.cache)
        if kind == "csv":
            lines = csv_to_json(lines)
            kind = "json"
        key = req.headers.get("idempotency-key") or None
        if key and not re.fullmatch(r"[A-Za-z0-9._:-]{8,100}", key):
            raise HTTPException(422, "Geçersiz Idempotency-Key")
        try:
            return await run_in_threadpool(save, req, kind, zone, reference, lines, key)
        except sa.exc.IntegrityError as exc:
            # Only retry a confirmed idempotency race, never unrelated failures.
            diag = getattr(exc.orig, "diag", None)
            if (
                not key
                or getattr(diag, "constraint_name", None)
                != "ux_batches_org_idempotency"
            ):
                raise
            return await run_in_threadpool(save, req, kind, zone, reference, lines, key)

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
                    pending=b.c.state.in_(("queued", "processing")),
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

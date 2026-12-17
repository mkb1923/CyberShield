from typing import Literal
from datetime import datetime, timezone, timedelta
import asyncio
import sqlalchemy as sa
from fastapi import Request, HTTPException, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, ConfigDict
from .schema_v5 import cases, history, notices, notify
from .insights import ins
from .schema_v4 import alerts, links
from .schema_v3 import e, keys, r, b


class Edit(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Literal["open", "investigating", "closed"] | None = None
    owner: str | None = Field(None, max_length=50)
    note: str = Field("", max_length=2000)


def rows(c, q):
    return [dict(x) for x in c.execute(q).mappings()]


def publish(cache):
    try:
        cache.publish("shield:changes", "refresh")
    except Exception:
        # Clients also reconcile state periodically.
        return


def register(m):
    @m.app.get("/api/keys")
    def key_list():
        with m.db.connect() as c:
            return rows(
                c,
                sa.select(
                    keys.c.digest.label("id"),
                    keys.c.kind,
                    keys.c.expires,
                    keys.c.revoked,
                ).order_by(keys.c.expires.desc()),
            )

    @m.app.get("/api/dashboard")
    def dashboard(req: Request):
        with m.db.connect() as c:
            items = rows(
                c,
                sa.select(
                    cases,
                    alerts.c.rule,
                    alerts.c.severity,
                    alerts.c.score,
                    alerts.c.observed,
                    alerts.c.group_key,
                    alerts.c.dimension,
                )
                .join(alerts)
                .order_by(cases.c.updated.desc(), cases.c.id.desc()),
            )
            for item in items:
                for k in ("first_seen", "last_seen", "updated"):
                    if not item[k].tzinfo:
                        item[k] = item[k].replace(tzinfo=timezone.utc)
            since = datetime.now(timezone.utc) - timedelta(hours=24)
            stats = c.execute(
                sa.select(
                    sa.func.count(),
                    sa.func.sum(
                        sa.case(
                            (
                                sa.and_(
                                    e.c.action.in_(["login", "4625"]),
                                    e.c.outcome == "failure",
                                ),
                                sa.case(
                                    (
                                        b.c.kind == "linux",
                                        sa.func.coalesce(
                                            e.c.attributes["attempts"].as_integer(), 1
                                        ),
                                    ),
                                    else_=1,
                                ),
                            ),
                            else_=0,
                        )
                    ),
                )
                .select_from(e.join(r).join(b))
                .where(e.c.occurred_at.between(since, datetime.now(timezone.utc)))
            ).one()
            ips = rows(
                c,
                sa.select(
                    e.c.src_ip,
                    sa.func.max(ins.c.location).label("location"),
                    sa.func.max(alerts.c.score).label("score"),
                )
                .select_from(
                    e.join(links)
                    .join(alerts)
                    .join(cases)
                    .outerjoin(ins, e.c.raw_id == ins.c.raw_id)
                )
                .where(e.c.src_ip.is_not(None), cases.c.status != "closed")
                .group_by(e.c.src_ip)
                .order_by(sa.func.max(alerts.c.score).desc())
                .limit(5),
            )
            mine = notices.c.recipient == req.state.user["id"]
            return dict(
                items=items,
                events=stats[0],
                failures=stats[1] or 0,
                timeline=rows(
                    c,
                    sa.select(e.c.raw_id, e.c.occurred_at, e.c.action, e.c.src_ip)
                    .order_by(e.c.occurred_at.desc(), e.c.raw_id.desc())
                    .limit(5),
                ),
                ips=ips,
                owners=list(
                    c.scalars(
                        sa.select(m.u.c.name).where(
                            m.u.c.active, m.u.c.role != "Viewer"
                        )
                    )
                ),
                notifications=rows(
                    c,
                    sa.select(notices)
                    .where(mine)
                    .order_by(notices.c.seen.is_not(None), notices.c.id.desc())
                    .limit(50),
                ),
                unread=c.scalar(
                    sa.select(sa.func.count()).where(mine, notices.c.seen.is_(None))
                ),
            )

    @m.app.post("/api/read")
    def read(req: Request, through: int):
        with m.db.begin() as c:
            c.execute(
                notices.update()
                .where(
                    notices.c.recipient == req.state.user["id"],
                    notices.c.id <= through,
                    notices.c.seen.is_(None),
                )
                .values(seen=sa.func.now())
            )
        publish(m.cache)
        return {"ok": True}

    @m.app.get("/api/health")
    def health():
        now = datetime.now(timezone.utc)
        with m.db.connect() as c:
            queue = dict(
                c.execute(
                    sa.select(b.c.state, sa.func.count()).group_by(b.c.state)
                ).all()
            )
            sources = []
            for kind, last in c.execute(
                sa.select(b.c.kind, sa.func.max(b.c.received)).group_by(b.c.kind)
            ):
                if not last.tzinfo:
                    last = last.replace(tzinfo=timezone.utc)
                sources.append(
                    dict(kind=kind, last=last, stale=now - last > timedelta(minutes=15))
                )
        return dict(
            queue=queue,
            sources=sources,
            workers={
                k: bool(m.cache.exists("pulse:" + k)) for k in ("worker", "insights")
            },
        )

    @m.app.get("/api/incidents/{aid}")
    def detail(aid: int):
        with m.db.connect() as c:
            return dict(
                chain=rows(
                    c,
                    sa.select(
                        e.c.src_ip,
                        e.c.occurred_at,
                        b.c.kind,
                        alerts.c.rule,
                        alerts.c.id,
                        e.c.raw_id,
                    )
                    .select_from(
                        links.join(alerts)
                        .join(e, links.c.raw_id == e.c.raw_id)
                        .join(r)
                        .join(b)
                    )
                    .where(
                        e.c.src_ip.in_(
                            sa.select(e.c.src_ip)
                            .join(links)
                            .where(links.c.alert_id == aid)
                            .correlate(None)
                        )
                    )
                    .order_by(e.c.occurred_at, e.c.raw_id, alerts.c.id),
                ),
                history=rows(
                    c,
                    sa.select(history)
                    .where(history.c.incident == aid)
                    .order_by(history.c.id.desc()),
                ),
                evidence=list(
                    c.scalars(
                        sa.select(links.c.raw_id)
                        .where(links.c.alert_id == aid)
                        .order_by(links.c.raw_id.desc())
                    )
                ),
            )

    @m.app.patch("/api/incidents/{aid}")
    def edit(aid: int, data: Edit, req: Request):
        with m.db.begin() as c:
            if c.dialect.name == "postgresql":
                c.execute(sa.text("SELECT pg_advisory_xact_lock(480034)"))
            row = c.execute(
                sa.select(cases).where(cases.c.id == aid).with_for_update()
            ).first()
            if not row:
                raise HTTPException(404, "Vaka bulunamadı")
            values = {}
            changes = []
            if data.owner is not None and (data.owner or None) != row.owner:
                if data.owner and not c.scalar(
                    sa.select(m.u.c.id).where(
                        m.u.c.name == data.owner, m.u.c.active, m.u.c.role != "Viewer"
                    )
                ):
                    raise HTTPException(422, "Geçersiz sorumlu")
                values["owner"] = data.owner or None
                changes.append(
                    f"{row.owner or 'Atanmamış'} → {data.owner or 'Atanmamış'}"
                )
            if data.status and data.status != row.status:
                if row.status == "closed":
                    raise HTTPException(409, "Kapanmış vaka tekrar açılamaz")
                values["status"] = data.status
                changes.append(f"{row.status} → {data.status}")
            if data.note:
                changes.append(data.note)
            if not changes:
                raise HTTPException(422, "Değişiklik girin")
            c.execute(
                cases.update()
                .where(cases.c.id == aid)
                .values(**values, updated=sa.func.now())
            )
            c.execute(
                history.insert().values(
                    incident=aid, actor=req.state.actor, detail=" · ".join(changes)
                )
            )
            notify(c, aid, f"{req.state.actor} vakayı güncelledi")
            req.state.target = str(aid)
            m.record(c, req, 200)
        req.state.logged = True
        publish(m.cache)
        return {"ok": True}

    def valid(ws):
        with m.db.connect() as c:
            return c.scalar(
                sa.select(m.u.c.name)
                .join(m.s)
                .where(
                    m.s.c.digest == m.digest(ws), m.s.c.expires > m.now(), m.u.c.active
                )
            )

    @m.app.websocket("/api/live")
    async def live(ws: WebSocket):
        from uuid import uuid4

        actor = await run_in_threadpool(valid, ws)
        allowed = actor and ws.headers.get("origin") == m.origin
        ws.state.actor = actor or "anonymous"
        ws.state.target = ""
        ws.state.rid = str(uuid4())
        ws.state.ip = ws.headers.get("x-real-ip") or ws.client.host
        ws.state.summary = "WS /api/live"

        def audit():
            with m.db.begin() as c:
                m.record(c, ws, 101 if allowed else 403)

        await run_in_threadpool(audit)
        if not allowed:
            await ws.close(code=1008)
            return
        sub = m.cache.pubsub(ignore_subscribe_messages=True)
        try:
            await run_in_threadpool(sub.subscribe, "shield:changes")
            await ws.accept()
            await ws.send_text("refresh")
            tick = 0
            while True:
                try:
                    await asyncio.wait_for(ws.receive_text(), timeout=1)
                except asyncio.TimeoutError:
                    pass
                tick += 1
                msg = await run_in_threadpool(sub.get_message)
                if msg or tick % 5 == 0:
                    if not await run_in_threadpool(valid, ws):
                        await ws.close(code=1008)
                        return
                    if msg or tick % 30 == 0:
                        await ws.send_text("refresh")
        except WebSocketDisconnect:
            pass
        finally:
            await run_in_threadpool(sub.close)

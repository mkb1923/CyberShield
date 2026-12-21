from datetime import datetime, timezone, timedelta
import asyncio
import sqlalchemy as sa
from fastapi import Request, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool
from .catalog import TERMINAL
from .schema_v5 import cases, notices
from .insights import ins
from .schema_v4 import alerts, links
from .schema_v3 import e, r, b
from .schema_v9 import keys as keys9
from .tenancy import ORG


def rows(c, q):
    return [dict(x) for x in c.execute(q).mappings()]


def channel(org):
    return f"shield:changes:{int(org)}"


def publish(cache, org=None):
    from .tenancy import ORG

    org = ORG.get() if org is None else org
    if org <= 0:
        return
    try:
        cache.publish(channel(org), "refresh")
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
                    keys9.c.digest.label("id"),
                    keys9.c.kind,
                    keys9.c.expires,
                    keys9.c.revoked,
                    keys9.c.source,
                    keys9.c.name,
                    keys9.c.last_used,
                )
                .where(keys9.c.org_id == ORG.get())
                .order_by(keys9.c.expires.desc()),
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
                .where(e.c.src_ip.is_not(None), cases.c.status.not_in(TERMINAL))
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
                            m.u.c.active, m.members(roles=("Analyst", "Admin"))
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

    @m.app.get("/api/notifications")
    def my_notifications(req: Request):
        mine = notices.c.recipient == req.state.user["id"]
        with m.db.connect() as c:
            return dict(
                items=rows(
                    c,
                    sa.select(notices)
                    .where(mine)
                    .order_by(notices.c.seen.is_not(None), notices.c.id.desc())
                    .limit(30),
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

    def valid(ws):
        """Return (user name, organization) for a live session, else None."""
        from .schema_v9 import memberships as ms
        from .schema_v10 import sessions as s9

        with m.db.connect() as c:
            row = c.execute(
                sa.select(
                    m.u10.c.name,
                    s9.c.org_id,
                    s9.c.sid,
                    m.u10.c.id,
                    ms.c.role,
                    m.u10.c.platform_admin,
                )
                .join(s9, s9.c.user_id == m.u10.c.id)
                .join(
                    ms,
                    sa.and_(ms.c.user_id == m.u10.c.id, ms.c.org_id == s9.c.org_id),
                )
                .where(
                    s9.c.digest == m.digest(ws),
                    s9.c.expires > m.now(),
                    m.u10.c.active,
                    ms.c.active,
                )
            ).first()
            if row and m.oidc.allowed(
                row.sid, row.org_id, row.id, row.role, row.platform_admin
            ):
                return tuple(row[:2])
            return None

    @m.app.websocket("/api/live")
    async def live(ws: WebSocket):
        from uuid import uuid4

        from .tenancy import ORG

        who = await run_in_threadpool(valid, ws)
        allowed = bool(who) and ws.headers.get("origin") == m.origin
        ws.state.actor = who[0] if who else "anonymous"
        org = who[1] if who else 0
        ORG.set(org)
        ws.state.target = ""
        ws.state.rid = str(uuid4())
        ws.state.ip = (m.trust_proxy and ws.headers.get("x-real-ip")) or ws.client.host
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
            await run_in_threadpool(sub.subscribe, channel(org))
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
                    if await run_in_threadpool(valid, ws) != who:
                        await ws.close(code=1008)
                        return
                    if msg or tick % 30 == 0:
                        await ws.send_text("refresh")
        except WebSocketDisconnect:
            pass
        finally:
            await run_in_threadpool(sub.close)

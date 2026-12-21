"""Asset inventory with security context (V9).

An asset is matched to telemetry by its ``kind``/``value`` pair: a host name
against ``events.host``, an account against ``events.account``, an IP against
``events.src_ip``. Criticality feeds the existing risk engine (risk.py).
"""

from datetime import datetime, timedelta, timezone

import sqlalchemy as sa
import csv
import io

from fastapi import HTTPException, Request
from pydantic import ValidationError

from .catalog import TERMINAL
from .intel import AssetIn
from .schema_v3 import e
from .schema_v8 import alerts, cases
from .schema_v9 import assets
from .util import aware

FIELDS = {"host": e.c.host, "account": e.c.account, "ip": e.c.src_ip}


def matches(kind, value):
    if kind == "ip":
        return e.c.src_ip == value
    col = FIELDS.get(kind)
    return None if col is None else sa.func.lower(col) == value.lower()


def context(c, a, since):
    """Last activity, alert/incident counts and current risk for one asset."""
    out = dict(last_seen=None, events_7d=0, alerts=0, open_incidents=0, risk=0)
    cond = matches(a["kind"], a["value"])
    if cond is not None:
        row = c.execute(
            sa.select(sa.func.max(e.c.occurred_at), sa.func.count()).where(
                cond, e.c.occurred_at >= since
            )
        ).one()
        last = c.scalar(sa.select(sa.func.max(e.c.occurred_at)).where(cond))
        out.update(last_seen=aware(last), events_7d=row[1])
    akey = sa.func.lower(alerts.c.group_key) == a["value"].lower()
    stats = c.execute(
        sa.select(
            sa.func.count(),
            sa.func.max(
                sa.case(
                    (
                        cases.c.status.not_in(TERMINAL),
                        sa.func.coalesce(alerts.c.risk_score, alerts.c.score),
                    ),
                    else_=0,
                )
            ),
            sa.func.count(
                sa.distinct(sa.case((cases.c.status.not_in(TERMINAL), cases.c.id)))
            ),
        )
        .select_from(alerts.join(cases, cases.c.id == alerts.c.id))
        .where(akey)
    ).one()
    out.update(alerts=stats[0], risk=int(stats[1] or 0), open_incidents=stats[2])
    out["status"] = (
        "at_risk"
        if out["risk"] >= 50
        else "watch"
        if out["open_incidents"]
        else "healthy"
        if out["last_seen"]
        else "unknown"
    )
    return out


def register(m):
    @m.app.get("/api/assets")
    def list_assets(category: str | None = None, q: str | None = None):
        since = datetime.now(timezone.utc) - timedelta(days=7)
        stmt = sa.select(assets).order_by(assets.c.criticality, assets.c.value)
        if category:
            stmt = stmt.where(assets.c.category == category)
        if q:
            like = "%" + q.lower().replace("%", "").replace("_", "")[:60] + "%"
            stmt = stmt.where(
                sa.or_(
                    sa.func.lower(assets.c.name).like(like),
                    sa.func.lower(assets.c.value).like(like),
                )
            )
        with m.db.connect() as c:
            out = []
            for x in c.execute(stmt.limit(500)).mappings():
                item = dict(x)
                item.update(context(c, item, since))
                out.append(item)
        return out

    @m.app.get("/api/assets/{aid}")
    def asset_detail(aid: int):
        since = datetime.now(timezone.utc) - timedelta(days=7)
        with m.db.connect() as c:
            a = (
                c.execute(sa.select(assets).where(assets.c.id == aid))
                .mappings()
                .first()
            )
            if not a:
                raise HTTPException(404, "Varlık bulunamadı")
            a = dict(a)
            a.update(context(c, a, since))
            cond = matches(a["kind"], a["value"])
            timeline = []
            if cond is not None:
                timeline = [
                    dict(x)
                    for x in c.execute(
                        sa.select(
                            e.c.raw_id,
                            e.c.occurred_at,
                            e.c.action,
                            e.c.outcome,
                            e.c.src_ip,
                            e.c.account,
                            e.c.host,
                        )
                        .where(cond)
                        .order_by(e.c.occurred_at.desc())
                        .limit(100)
                    ).mappings()
                ]
            akey = sa.func.lower(alerts.c.group_key) == a["value"].lower()
            related = [
                dict(x)
                for x in c.execute(
                    sa.select(
                        alerts.c.id,
                        alerts.c.rule,
                        alerts.c.severity,
                        alerts.c.occurred_at,
                        sa.func.coalesce(alerts.c.risk_score, alerts.c.score).label(
                            "risk"
                        ),
                        cases.c.status,
                        sa.func.coalesce(cases.c.parent, cases.c.id).label("incident"),
                    )
                    .join(cases, cases.c.id == alerts.c.id)
                    .where(akey)
                    .order_by(alerts.c.occurred_at.desc())
                    .limit(100)
                ).mappings()
            ]
        return dict(asset=a, timeline=timeline, alerts=related)

    @m.app.post("/api/assets/import")
    async def import_assets(req: Request, update: bool = False):
        """CSV import: kind,value,name,category,criticality,os,owner,environment,
        tags (separated by ;),label. Existing assets are skipped unless
        ``update=true``. Every row is validated; the import is all-or-nothing."""
        body = await req.body()
        if len(body) > 1048576:
            raise HTTPException(413, "En fazla 1 MiB")
        try:
            text = body.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise HTTPException(422, "Dosya UTF-8 olmalı")
        rows = list(csv.DictReader(io.StringIO(text)))
        if not rows or len(rows) > 2000:
            raise HTTPException(422, "1 ile 2000 arasında satır gerekli")
        parsed, errors = [], []
        for n, row in enumerate(rows, 2):
            row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            row["tags"] = [t for t in row.get("tags", "").split(";") if t.strip()]
            row = {k: v for k, v in row.items() if v not in ("", None) or k == "tags"}
            row.setdefault("criticality", "medium")
            try:
                parsed.append(AssetIn.model_validate(row))
            except ValidationError as exc:
                errors.append(
                    dict(line=n, error="; ".join(x["msg"] for x in exc.errors())[:200])
                )
        if errors:
            raise HTTPException(
                422, dict(message="Geçersiz satırlar", rows=errors[:50])
            )
        created = updated = skipped = 0
        with m.db.begin() as c:
            m.lock_admin(c, req)
            for a in parsed:
                old = c.scalar(
                    sa.select(assets.c.id).where(
                        assets.c.kind == a.kind, assets.c.value == a.value
                    )
                )
                if old is None:
                    c.execute(assets.insert().values(**a.model_dump()))
                    created += 1
                elif update:
                    c.execute(
                        assets.update()
                        .where(assets.c.id == old)
                        .values(**a.model_dump())
                    )
                    updated += 1
                else:
                    skipped += 1
            req.state.target = (
                f"içe aktarma: {created} yeni, {updated} güncel, {skipped} atlandı"
            )
            req.state.category = "asset"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(created=created, updated=updated, skipped=skipped)

    @m.app.post("/api/assets")
    def add_asset(data: AssetIn, req: Request):
        try:
            with m.db.begin() as c:
                m.lock_admin(c, req)
                aid = c.execute(
                    assets.insert().values(**data.model_dump()).returning(assets.c.id)
                ).scalar()
                req.state.target = f"{data.kind} {data.value} {data.criticality}"
                req.state.category = "asset"
                req.state.resource = f"asset:{aid}"
                m.record(c, req, 200)
        except sa.exc.IntegrityError:
            raise HTTPException(409, "Varlık zaten kayıtlı")
        req.state.logged = True
        return dict(id=aid)

    @m.app.put("/api/assets/{aid}")
    def edit_asset(aid: int, data: AssetIn, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            old = (
                c.execute(sa.select(assets).where(assets.c.id == aid))
                .mappings()
                .first()
            )
            if not old:
                raise HTTPException(404, "Varlık bulunamadı")
            new = data.model_dump()
            c.execute(assets.update().where(assets.c.id == aid).values(**new))
            req.state.target = f"#{aid} {data.value}"
            req.state.category = "asset"
            req.state.resource = f"asset:{aid}"
            req.state.changes = dict(
                before={k: old[k] for k in new if old[k] != new[k]},
                after={k: new[k] for k in new if old[k] != new[k]},
            )
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @m.app.delete("/api/assets/{aid}")
    def remove_asset(aid: int, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if not c.execute(assets.delete().where(assets.c.id == aid)).rowcount:
                raise HTTPException(404, "Varlık bulunamadı")
            req.state.target = f"#{aid}"
            req.state.category = "asset"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

"""Threat hunting over historical events (V9).

Queries are a constrained JSON structure compiled to parameterised SQLAlchemy
expressions: a fixed set of fields, a fixed set of operators and bound values.
There is no way to submit SQL. Row level security limits every query to the
caller's organization.
"""

from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.dialects.postgresql import CIDR
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .schema_v3 import e
from .schema_v4 import alerts, links
from .schema_v8 import cases, evidence
from .schema_v9 import assets, saved_searches
from .util import csv_bytes

Field_ = Literal["src_ip", "account", "host", "action", "outcome"]
Op = Literal["eq", "neq", "contains", "in", "cidr", "exists"]
MAX_RANGE = timedelta(days=366)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Cond(Strict):
    field: Field_
    op: Op = "eq"
    value: str | list[str] = ""

    @model_validator(mode="after")
    def check(self):
        values = self.value if isinstance(self.value, list) else [self.value]
        if len(values) > 50 or any(len(v) > 255 for v in values):
            raise ValueError("En fazla 50 değer, değer başına 255 karakter")
        if self.op == "in" and not isinstance(self.value, list):
            self.value = [v.strip() for v in str(self.value).split(",") if v.strip()]
        if self.op == "in" and (
            not 1 <= len(self.value) <= 50 or any(not v.strip() for v in self.value)
        ):
            raise ValueError("1–50 boş olmayan değer gerekli")
        if self.op != "in" and isinstance(self.value, list):
            raise ValueError("Liste yalnız 'in' işleciyle kullanılabilir")
        if self.op == "cidr":
            if self.field != "src_ip":
                raise ValueError("cidr yalnız src_ip için")
            self.value = str(ip_network(self.value, strict=False))
        elif self.field == "src_ip" and self.op in ("eq", "neq"):
            self.value = str(ip_address(self.value))
        elif self.field == "src_ip" and self.op == "in":
            self.value = [str(ip_address(v)) for v in self.value]
        elif self.op not in ("exists",) and not values[0]:
            raise ValueError("Değer gerekli")
        return self


class HuntQuery(Strict):
    conditions: list[Cond] = Field(default_factory=list, max_length=10)
    match: Literal["all", "any"] = "all"
    start: datetime
    end: datetime
    asset: int | None = None
    alerted: bool | None = None
    severity: Literal["Düşük", "Orta", "Yüksek", "Kritik"] | None = None
    page: int = Field(1, ge=1, le=1000)
    size: int = Field(50, ge=1, le=200)

    @field_validator("start", "end")
    @classmethod
    def aware(cls, v):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)

    @model_validator(mode="after")
    def window(self):
        if self.end <= self.start or self.end - self.start > MAX_RANGE:
            raise ValueError("Zaman aralığı 0–366 gün olmalı")
        return self


def column(name):
    return {
        "src_ip": e.c.src_ip,
        "account": e.c.account,
        "host": e.c.host,
        "action": e.c.action,
        "outcome": e.c.outcome,
    }[name]


def clause(c, cond):
    col = column(cond.field)
    text = sa.cast(col, sa.String) if cond.field == "src_ip" else col
    if cond.op == "exists":
        return col.is_not(None)
    if cond.op == "eq":
        return (
            col == cond.value
            if cond.field == "src_ip"
            else sa.func.lower(col) == cond.value.lower()
        )
    if cond.op == "neq":
        return (
            sa.or_(col.is_(None), col != cond.value)
            if cond.field == "src_ip"
            else sa.or_(col.is_(None), sa.func.lower(col) != cond.value.lower())
        )
    if cond.op == "contains":
        return sa.func.lower(text).contains(cond.value.lower(), autoescape=True)
    if cond.op == "in":
        if cond.field == "src_ip":
            return col.in_(cond.value)
        return sa.func.lower(col).in_([v.lower() for v in cond.value])
    if cond.op == "cidr":
        if c.dialect.name != "postgresql":
            raise HTTPException(422, "cidr işleci PostgreSQL gerektirir")
        return col.op("<<=")(sa.cast(cond.value, CIDR))
    raise HTTPException(422, "Geçersiz işleç")


def matches(cond, event):
    """Pure-Python twin of ``clause`` used by rule tests and custom rules."""
    raw = event.get(cond.field)
    value = None if raw is None else str(raw)
    if cond.op == "exists":
        return value not in (None, "")
    if value is None:
        return cond.op == "neq"
    low = value.lower()
    if cond.op == "eq":
        return low == str(cond.value).lower()
    if cond.op == "neq":
        return low != str(cond.value).lower()
    if cond.op == "contains":
        return str(cond.value).lower() in low
    if cond.op == "in":
        return low in {v.lower() for v in cond.value}
    if cond.op == "cidr":
        try:
            return ip_address(value) in ip_network(cond.value)
        except ValueError:
            return False
    return False


def build(c, q):
    stmt = sa.select(
        e.c.raw_id,
        e.c.occurred_at,
        e.c.src_ip,
        e.c.account,
        e.c.host,
        e.c.action,
        e.c.outcome,
    ).where(e.c.occurred_at >= q.start, e.c.occurred_at <= q.end)
    parts = [clause(c, x) for x in q.conditions]
    if parts:
        stmt = stmt.where(sa.and_(*parts) if q.match == "all" else sa.or_(*parts))
    if q.asset:
        a = c.execute(
            sa.select(assets.c.kind, assets.c.value).where(assets.c.id == q.asset)
        ).first()
        if not a or a.kind not in ("host", "account", "ip"):
            raise HTTPException(404, "Varlık bulunamadı")
        stmt = stmt.where(
            clause(
                c,
                Cond(
                    field={"host": "host", "account": "account", "ip": "src_ip"}[
                        a.kind
                    ],
                    op="eq",
                    value=a.value,
                ),
            )
        )
    if q.alerted is not None or q.severity:
        linked = sa.select(links.c.raw_id).join(alerts, alerts.c.id == links.c.alert_id)
        if q.severity:
            linked = linked.where(alerts.c.severity == q.severity)
        stmt = stmt.where(
            e.c.raw_id.in_(linked)
            if q.alerted is not False
            else e.c.raw_id.not_in(linked)
        )
    return stmt


def run(c, q, limit=None):
    stmt = build(c, q)
    total = c.scalar(sa.select(sa.func.count()).select_from(stmt.subquery()))
    rows = [
        dict(x)
        for x in c.execute(
            stmt.order_by(e.c.occurred_at.desc(), e.c.raw_id.desc())
            .limit(limit or q.size)
            .offset(0 if limit else (q.page - 1) * q.size)
        ).mappings()
    ]
    ids = [x["raw_id"] for x in rows]
    related = {}
    if ids:
        for raw, aid, rule, sev, inc in c.execute(
            sa.select(
                links.c.raw_id,
                alerts.c.id,
                alerts.c.rule,
                alerts.c.severity,
                sa.func.coalesce(cases.c.parent, cases.c.id),
            )
            .join(alerts, alerts.c.id == links.c.alert_id)
            .join(cases, cases.c.id == alerts.c.id)
            .where(links.c.raw_id.in_(ids))
        ):
            related.setdefault(raw, []).append(
                dict(alert=aid, rule=rule, severity=sev, incident=inc)
            )
    for x in rows:
        x["src_ip"] = str(x["src_ip"]) if x["src_ip"] is not None else None
        x["alerts"] = related.get(x["raw_id"], [])
    return total, rows


def timeline(c, q):
    from .soc import bucket

    unit = "hour" if q.end - q.start <= timedelta(days=3) else "day"
    sub = build(c, q).subquery()
    b = bucket(c, sub.c.occurred_at, unit).label("t")
    return unit, [
        dict(t=str(t), n=n)
        for t, n in c.execute(sa.select(b, sa.func.count()).group_by(b).order_by(b))
    ]


class Saved(Strict):
    name: str = Field(min_length=2, max_length=100)
    query: dict
    shared: bool = False


class ToIncident(Strict):
    title: str = Field(min_length=3, max_length=200)
    severity: Literal["Düşük", "Orta", "Yüksek", "Kritik"]
    description: str = Field("", max_length=4000)
    raw_ids: list[int] = Field(min_length=1, max_length=100)


def register(m):
    @m.app.get("/api/hunt/fields")
    def fields():
        return dict(
            fields=list(Field_.__args__),
            operators=list(Op.__args__),
            max_conditions=10,
            max_range_days=MAX_RANGE.days,
        )

    @m.app.post("/api/hunt/search")
    def search(q: HuntQuery, req: Request, format: Literal["json", "csv"] = "json"):
        req.state.target = (
            f"{len(q.conditions)} koşul {q.start:%Y-%m-%d}–{q.end:%Y-%m-%d}"
        )
        req.state.category = "hunt"
        with m.db.connect() as c:
            if c.dialect.name == "postgresql":
                c.exec_driver_sql("SET LOCAL statement_timeout = '5s'")
            if format == "csv":
                _, rows = run(c, q, limit=10000)
                cols = [
                    "raw_id",
                    "occurred_at",
                    "src_ip",
                    "account",
                    "host",
                    "action",
                    "outcome",
                ]
                return Response(
                    csv_bytes([cols] + [[x[k] for k in cols] for x in rows]),
                    media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="hunt.csv"'},
                )
            total, rows = run(c, q)
            unit, series = timeline(c, q)
        return dict(
            total=total,
            page=q.page,
            size=q.size,
            items=rows,
            timeline=series,
            unit=unit,
        )

    @m.app.get("/api/hunt/saved")
    def saved(req: Request):
        with m.db.connect() as c:
            return [
                dict(x)
                for x in c.execute(
                    sa.select(saved_searches)
                    .where(
                        sa.or_(
                            saved_searches.c.owner == req.state.actor,
                            saved_searches.c.shared,
                        )
                    )
                    .order_by(saved_searches.c.name)
                ).mappings()
            ]

    @m.app.post("/api/hunt/saved")
    def save(data: Saved, req: Request):
        HuntQuery.model_validate(data.query)  # reject unusable searches early
        with m.db.begin() as c:
            sid = c.execute(
                saved_searches.insert()
                .values(
                    name=data.name,
                    query=data.query,
                    shared=data.shared,
                    owner=req.state.actor,
                )
                .returning(saved_searches.c.id)
            ).scalar()
        return dict(id=sid)

    @m.app.delete("/api/hunt/saved/{sid}")
    def unsave(sid: int, req: Request):
        with m.db.begin() as c:
            if not c.execute(
                saved_searches.delete().where(
                    saved_searches.c.id == sid,
                    saved_searches.c.owner == req.state.actor,
                )
            ).rowcount:
                raise HTTPException(404, "Kayıtlı arama bulunamadı")
        return {"ok": True}

    @m.app.post("/api/hunt/incident")
    def to_incident(data: ToIncident, req: Request):
        from .incidents import NewIncident

        with m.db.connect() as c:
            found = c.execute(
                sa.select(
                    e.c.raw_id,
                    e.c.src_ip,
                    e.c.account,
                    e.c.host,
                    e.c.action,
                    e.c.occurred_at,
                ).where(e.c.raw_id.in_(data.raw_ids))
            ).all()
        if len(found) != len(set(data.raw_ids)):
            raise HTTPException(404, "Olay bulunamadı")
        first = found[0]
        res = m.create_incident(
            NewIncident(
                title=data.title,
                severity=data.severity,
                description=data.description or f"Tehdit avından {len(found)} olay",
                ip=str(first.src_ip) if first.src_ip else None,
                account=first.account,
                host=first.host,
            ),
            req,
        )
        with m.db.begin() as c:
            c.execute(
                evidence.insert(),
                [
                    dict(
                        incident=res["id"],
                        kind="event",
                        raw_id=x.raw_id,
                        label=f"{x.action} · {x.src_ip or x.account or x.host or ''}"[
                            :200
                        ],
                        added_by=req.state.actor,
                    )
                    for x in found
                ],
            )
        return res

"""Incident investigation workflow.

An incident is keyed by its primary alert (``incidents.id == alerts.id``).
Correlated alerts are attached as children through ``incidents.parent``;
their status and owner mirror the parent. Every change writes an immutable
``incident_history`` row and an audit log entry in the same transaction.
"""

import json
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import engine
from .operations import publish
from .catalog import STATES, TERMINAL, TRANSITIONS, describe
from .risk import current as risk_now
from .schema_v3 import b, e, r
from .schema_v4 import links
from .schema_v5 import notify
from .schema_v8 import actions, alerts, cases, evidence, history
from .util import aware, csv_bytes, plain

Severity = Literal["Düşük", "Orta", "Yüksek", "Kritik"]
Verdict = Literal["true_positive", "false_positive", "benign", "undetermined"]
STATE_LABEL = dict(
    open="Açık",
    investigating="İnceleniyor",
    contained="Kontrol altında",
    resolved="Çözüldü",
    closed="Kapalı",
)
MANUAL_SCORE = {"Düşük": 15, "Orta": 40, "Yüksek": 65, "Kritik": 85}


class Edit(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: (
        Literal["open", "investigating", "contained", "resolved", "closed"] | None
    ) = None
    owner: str | None = Field(None, max_length=50)
    note: str = Field("", max_length=2000)
    severity: Severity | Literal[""] | None = None
    resolution: str | None = Field(None, max_length=4000)
    verdict: Verdict | None = None


class NewIncident(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=3, max_length=200)
    severity: Severity
    description: str = Field("", max_length=4000)
    ip: str | None = Field(None, max_length=64)
    account: str | None = Field(None, max_length=255)
    host: str | None = Field(None, max_length=255)
    alerts: list[int] = Field(default_factory=list, max_length=50)

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, v):
        return str(ip_address(v)) if v else None


class EvidenceIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    label: str = Field(min_length=1, max_length=200)
    content: str = Field("", max_length=4000)
    raw_id: int | None = Field(None, gt=0)
    category: (
        Literal[
            "log",
            "network",
            "endpoint",
            "identity",
            "email",
            "malware_sample",
            "document",
            "screenshot",
            "other",
        ]
        | None
    ) = None


class Link(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert: int = Field(gt=0)


def lock(c):
    if c.dialect.name == "postgresql":
        c.execute(sa.text("SELECT pg_advisory_xact_lock(480034)"))


LIST_COLS = (
    cases.c.id,
    cases.c.title,
    cases.c.status,
    cases.c.owner,
    cases.c.severity,
    cases.c.severity_override,
    cases.c.risk,
    cases.c.first_seen,
    cases.c.last_seen,
    cases.c.updated,
    cases.c.groups,
    cases.c.kind,
    cases.c.alert_count,
    cases.c.reopened,
    cases.c.verdict,
    cases.c.closed_at,
    alerts.c.rule,
    alerts.c.score,
    alerts.c.confidence,
    alerts.c.detected_at,
)


def filtered(
    status=None,
    severity=None,
    owner=None,
    q=None,
    rule=None,
    start=None,
    end=None,
    verdict=None,
):
    query = (
        sa.select(*LIST_COLS)
        .select_from(cases.join(alerts, alerts.c.id == cases.c.id))
        .where(cases.c.parent.is_(None))
    )
    if status == "active":
        query = query.where(cases.c.status.not_in(TERMINAL))
    elif status:
        query = query.where(cases.c.status == status)
    if severity:
        query = query.where(cases.c.severity == severity)
    if owner == "-":
        query = query.where(cases.c.owner.is_(None))
    elif owner:
        query = query.where(cases.c.owner == owner)
    if rule:
        query = query.where(alerts.c.rule == rule)
    if verdict:
        query = query.where(cases.c.verdict == verdict)
    if start:
        query = query.where(cases.c.last_seen >= start)
    if end:
        query = query.where(cases.c.first_seen <= end)
    if q:
        like = (
            "%"
            + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            + "%"
        )
        conds = [
            sa.func.lower(cases.c.title).like(like, escape="\\"),
            sa.func.lower(alerts.c.group_key).like(like, escape="\\"),
            sa.func.lower(sa.func.coalesce(cases.c.owner, "")).like(like, escape="\\"),
            sa.func.lower(alerts.c.rule).like(like, escape="\\"),
        ]
        if q.isdigit():
            conds.append(cases.c.id == int(q))
        query = query.where(sa.or_(*conds))
    return query


SORTS = dict(
    updated=(cases.c.updated.desc(), cases.c.id.desc()),
    risk=(cases.c.risk.desc(), cases.c.id.desc()),
    last_seen=(cases.c.last_seen.desc(), cases.c.id.desc()),
    id=(cases.c.id.desc(),),
)


def item(row):
    d = plain(row)
    d["state_label"] = STATE_LABEL.get(d["status"], d["status"])
    d["rule_title"] = describe(d["rule"])["title"]
    return d


def members(c, iid):
    return c.execute(
        sa.select(
            alerts,
            cases.c.status,
            cases.c.first_seen,
            cases.c.last_seen,
            cases.c.parent,
        )
        .join(cases, cases.c.id == alerts.c.id)
        .where(sa.or_(cases.c.id == iid, cases.c.parent == iid))
        .order_by(alerts.c.id)
    ).all()


def alert_view(row):
    d = plain(row)
    d.update(describe(d["rule"]))
    d["risk_now"] = risk_now(d)
    return d


def detail_payload(c, iid):
    inc = c.execute(sa.select(cases).where(cases.c.id == iid)).first()
    if not inc:
        raise HTTPException(404, "Vaka bulunamadı")
    top = inc.parent or iid
    if top != iid:
        inc = c.execute(sa.select(cases).where(cases.c.id == top)).one()
    group = [alert_view(a) for a in members(c, top)]
    ids = [a["id"] for a in group]
    hist = [
        plain(h)
        for h in c.execute(
            sa.select(history)
            .where(history.c.incident.in_(ids))
            .order_by(history.c.id.desc())
        )
    ]
    raw = list(
        c.scalars(
            sa.select(links.c.raw_id)
            .where(links.c.alert_id.in_(ids))
            .distinct()
            .order_by(links.c.raw_id.desc())
        )
    )
    sample = [
        plain(x)
        for x in c.execute(
            sa.select(
                e.c.raw_id,
                e.c.occurred_at,
                e.c.src_ip,
                e.c.account,
                e.c.host,
                e.c.action,
                e.c.outcome,
                r.c.raw,
                b.c.kind,
            )
            .select_from(e.join(r).join(b))
            .where(e.c.raw_id.in_(raw[:50]))
            .order_by(e.c.occurred_at.desc(), e.c.raw_id.desc())
        )
    ]
    items = [
        plain(x)
        for x in c.execute(
            sa.select(evidence)
            .where(evidence.c.incident == top)
            .order_by(evidence.c.id.desc())
        )
    ]
    responses = [
        plain(x)
        for x in c.execute(
            sa.select(actions)
            .where(actions.c.incident == top)
            .order_by(actions.c.id.desc())
        )
    ]
    timeline = [
        dict(
            at=a["detected_at"] or a["first_seen"],
            kind="detection",
            actor="cybershield",
            text=f"Alarm #{a['id']} · {a['title']} · {a['severity']} · risk {a['risk_now']['score']}",
        )
        for a in group
    ] + [
        dict(
            at=h["at"],
            kind=h.get("kind") or "update",
            actor=h["actor"],
            text=h["detail"],
        )
        for h in hist
    ]
    timeline.sort(
        key=lambda x: (aware(x["at"]) or datetime.min.replace(tzinfo=timezone.utc))
    )
    mitre, recs = {}, []
    for a in group:
        for t in a["mitre"]:
            mitre[t["id"]] = t
        for rec in a["recommendations"]:
            if rec not in recs:
                recs.append(rec)
    info = item(c.execute(filtered().where(cases.c.id == top)).one())
    info.update(resolution=inc.resolution, created_by=inc.created_by, parent=inc.parent)
    # The incident's risk is driven by its riskiest alert (same rule as the
    # stored incidents.risk column), shown with the current recency decay.
    driver = max(group, key=lambda a: (a["risk_now"]["score"], a["id"] == top))
    return dict(
        incident=info,
        alerts=group,
        history=hist,
        evidence=raw,
        events=sample,
        items=items,
        responses=responses,
        timeline=timeline,
        mitre=list(mitre.values()),
        recommendations=recs,
        risk=dict(driver["risk_now"], alert=driver["id"]),
        transitions=sorted(TRANSITIONS.get(inc.status, ())),
    )


def write_history(c, iid, actor, kind, text):
    c.execute(
        history.insert().values(
            incident=iid, actor=actor, detail=text[:4000], kind=kind
        )
    )


def adopt(c, iid, aid, actor):
    """Attach alert ``aid`` (and its children) to incident ``iid``."""
    row = c.execute(sa.select(cases).where(cases.c.id == aid).with_for_update()).first()
    if not row:
        raise HTTPException(404, f"Alarm #{aid} bulunamadı")
    old = row.parent or aid
    if old == iid:
        return
    parent = c.execute(sa.select(cases).where(cases.c.id == iid)).one()
    c.execute(
        cases.update()
        .where(sa.or_(cases.c.id == old, cases.c.parent == old))
        .values(
            parent=iid, status=parent.status, owner=parent.owner, updated=sa.func.now()
        )
    )
    write_history(c, iid, actor, "correlation", f"Vaka #{old} bu vakaya bağlandı")
    write_history(c, old, actor, "correlation", f"Vaka #{iid} altına taşındı")
    engine.refresh(c, iid)


def register(m):
    app = m.app

    def parse_range(start, end):
        if any(t and not t.tzinfo for t in (start, end)) or (
            start and end and start > end
        ):
            raise HTTPException(422, "Saat dilimli tarih aralığı gerekli")
        return start, end

    @app.get("/api/incidents")
    def list_incidents(
        status: str | None = Query(
            None, pattern="^(active|open|investigating|contained|resolved|closed)$"
        ),
        severity: Severity | None = None,
        owner: str | None = Query(None, max_length=50),
        q: str = Query("", max_length=200),
        rule: str | None = Query(None, max_length=50),
        verdict: Verdict | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        sort: Literal["updated", "risk", "last_seen", "id"] = "updated",
        page: int = Query(1, ge=1, le=100000),
        size: int = Query(25, ge=1, le=100),
    ):
        start, end = parse_range(start, end)
        query = filtered(status, severity, owner, q, rule, start, end, verdict)
        with m.db.connect() as c:
            total = c.scalar(sa.select(sa.func.count()).select_from(query.subquery()))
            rows = c.execute(
                query.order_by(*SORTS[sort]).limit(size).offset((page - 1) * size)
            ).all()
            owners = list(
                c.scalars(
                    sa.select(m.u.c.name)
                    .where(m.u.c.active, m.members(roles=("Analyst", "Admin")))
                    .order_by(m.u.c.name)
                )
            )
        return dict(
            items=[item(x) for x in rows],
            total=total,
            page=page,
            size=size,
            owners=owners,
            states=STATES,
        )

    @app.get("/api/incidents/export")
    def export_incidents(
        format: Literal["csv", "json"] = "csv",
        status: str | None = Query(
            None, pattern="^(active|open|investigating|contained|resolved|closed)$"
        ),
        severity: Severity | None = None,
        q: str = Query("", max_length=200),
        start: datetime | None = None,
        end: datetime | None = None,
    ):
        start, end = parse_range(start, end)
        with m.db.connect() as c:
            rows = [
                item(x)
                for x in c.execute(
                    filtered(status, severity, None, q, None, start, end)
                    .order_by(cases.c.id.desc())
                    .limit(10001)
                )
            ]
        if len(rows) > 10000:
            raise HTTPException(422, "10.000 kayıt sınırı aşıldı. Filtreleri daraltın.")
        headers = {
            "Content-Disposition": f'attachment; filename="CyberShield-incidents.{format}"'
        }
        if format == "json":
            return Response(
                json.dumps(rows, default=str, ensure_ascii=False),
                media_type="application/json",
                headers=headers,
            )
        cols = [
            "id",
            "title",
            "status",
            "severity",
            "risk",
            "owner",
            "rule",
            "alert_count",
            "first_seen",
            "last_seen",
            "verdict",
            "reopened",
        ]
        return Response(
            csv_bytes([cols] + [[x.get(k) for k in cols] for x in rows]),
            media_type="text/csv",
            headers=headers,
        )

    @app.post("/api/incidents")
    def create_incident(data: NewIncident, req: Request):
        from .detection import current

        with m.db.begin() as c:
            lock(c)
            now = datetime.now(timezone.utc)
            key = data.ip or data.account or data.host or "manual"
            score = MANUAL_SCORE[data.severity]
            aid = c.execute(
                alerts.insert().values(
                    version=current(c).version,
                    rule="manual_report",
                    dimension="manual",
                    group_key=key[:255],
                    anchor=None,
                    occurred_at=now,
                    observed=0,
                    threshold=0,
                    score=score,
                    severity=data.severity,
                    risk=dict(
                        version=1,
                        weight=score,
                        excess=0,
                        ip_reputation=None,
                        anomaly=None,
                    ),
                    category="manual",
                    confidence=100,
                    risk_score=score,
                    details=dict(
                        explanation=data.description or data.title,
                        reporter=req.state.actor,
                    ),
                    detected_at=now,
                    duplicates=0,
                )
            ).inserted_primary_key[0]
            groups = [
                [d, v]
                for d, v in (
                    ("src_ip", data.ip),
                    ("account", data.account),
                    ("host", data.host),
                )
                if v
            ]
            c.execute(
                cases.insert().values(
                    id=aid,
                    first_seen=now,
                    last_seen=now,
                    groups=groups or [["manual", key]],
                    status="open",
                    updated=now,
                    title=data.title,
                    severity=data.severity,
                    kind="manual",
                    created_by=req.state.actor,
                    alert_count=1,
                    reopened=0,
                    risk=score,
                )
            )
            write_history(
                c,
                aid,
                req.state.actor,
                "created",
                f"Vaka manuel oluşturuldu · {data.severity}"
                + (f" · {data.description}" if data.description else ""),
            )
            for other in data.alerts:
                adopt(c, aid, other, req.state.actor)
            engine.refresh(c, aid)
            notify(c, aid, f"{req.state.actor} yeni vaka oluşturdu")
            req.state.target = f"#{aid} {data.title}"
            m.record(c, req, 200)
        req.state.logged = True
        publish(m.cache)
        return dict(id=aid)

    m.create_incident = create_incident

    @app.get("/api/incidents/{iid}")
    def detail(iid: int):
        with m.db.connect() as c:
            return detail_payload(c, iid)

    @app.patch("/api/incidents/{iid}")
    def edit(iid: int, data: Edit, req: Request):
        actor = req.state.actor
        with m.db.begin() as c:
            lock(c)
            row = c.execute(
                sa.select(cases).where(cases.c.id == iid).with_for_update()
            ).first()
            if not row:
                raise HTTPException(404, "Vaka bulunamadı")
            if row.parent:
                raise HTTPException(
                    409, f"Bu alarm #{row.parent} vakasına bağlı; ana vakayı düzenleyin"
                )
            values, entries = {}, []
            if data.owner is not None and (data.owner or None) != row.owner:
                if data.owner and not c.scalar(
                    sa.select(m.u.c.id).where(
                        m.u.c.name == data.owner,
                        m.u.c.active,
                        m.members(roles=("Analyst", "Admin")),
                    )
                ):
                    raise HTTPException(422, "Geçersiz sorumlu")
                values["owner"] = data.owner or None
                entries.append(
                    (
                        "owner",
                        f"Sorumlu: {row.owner or 'Atanmamış'} → {data.owner or 'Atanmamış'}",
                    )
                )
            if data.status and data.status != row.status:
                if data.status not in TRANSITIONS.get(row.status, ()):
                    raise HTTPException(
                        409, f"Geçersiz durum geçişi: {row.status} → {data.status}"
                    )
                reopening = row.status in TERMINAL and data.status not in TERMINAL
                if reopening and not data.note:
                    raise HTTPException(
                        422, "Yeniden açma gerekçesini not olarak girin"
                    )
                if data.status in TERMINAL and not (
                    data.note or data.resolution or row.resolution
                ):
                    raise HTTPException(422, "Çözüm özeti veya not girin")
                values["status"] = data.status
                if data.status != "open":
                    from .schema_v9 import cases as cases9

                    c.execute(
                        cases9.update()
                        .where(cases9.c.id == iid, cases9.c.acknowledged_at.is_(None))
                        .values(acknowledged_at=datetime.now(timezone.utc))
                    )
                if data.status in TERMINAL:
                    values["closed_at"] = datetime.now(timezone.utc)
                if reopening:
                    values["reopened"] = (row.reopened or 0) + 1
                    values["closed_at"] = None
                entries.append(
                    (
                        "reopened" if reopening else "status",
                        f"Durum: {row.status} → {data.status}",
                    )
                )
            if (
                data.severity is not None
                and (data.severity or None) != row.severity_override
            ):
                values["severity_override"] = data.severity or None
                entries.append(
                    (
                        "severity",
                        f"Önem derecesi: {row.severity_override or row.severity} → {data.severity or 'otomatik'}",
                    )
                )
            if data.resolution is not None and data.resolution != (
                row.resolution or ""
            ):
                values["resolution"] = data.resolution or None
                entries.append(("resolution", f"Çözüm özeti: {data.resolution}"))
            if data.verdict and data.verdict != row.verdict:
                values["verdict"] = data.verdict
                entries.append(
                    ("verdict", f"Değerlendirme: {row.verdict or '—'} → {data.verdict}")
                )
            if data.note:
                entries.append(("note", data.note))
            if not entries:
                raise HTTPException(422, "Değişiklik girin")
            c.execute(
                cases.update()
                .where(cases.c.id == iid)
                .values(**values, updated=sa.func.now())
            )
            mirror = {k: values[k] for k in ("status", "owner") if k in values}
            if mirror:
                c.execute(
                    cases.update()
                    .where(cases.c.parent == iid)
                    .values(**mirror, updated=sa.func.now())
                )
            for kind, text in entries:
                write_history(c, iid, actor, kind, text)
            engine.refresh(c, iid)
            notify(c, iid, f"{actor} vakayı güncelledi")
            req.state.target = f"#{iid} " + " · ".join(t for _, t in entries)[:400]
            m.record(c, req, 200)
        req.state.logged = True
        publish(m.cache)
        return {"ok": True}

    @app.post("/api/incidents/{iid}/evidence")
    def add_evidence(iid: int, data: EvidenceIn, req: Request):
        with m.db.begin() as c:
            row = c.execute(
                sa.select(cases.c.id, cases.c.parent).where(cases.c.id == iid)
            ).first()
            if not row or row.parent:
                raise HTTPException(404, "Vaka bulunamadı")
            if data.raw_id and not c.scalar(
                sa.select(e.c.raw_id).where(e.c.raw_id == data.raw_id)
            ):
                raise HTTPException(422, "Olay bulunamadı")
            eid = c.execute(
                evidence.insert().values(
                    incident=iid,
                    kind="event" if data.raw_id else "note",
                    raw_id=data.raw_id,
                    label=data.label,
                    content=data.content or None,
                    added_by=req.state.actor,
                )
            ).inserted_primary_key[0]
            if data.category:
                c.execute(
                    sa.table(
                        "incident_evidence", sa.column("id"), sa.column("category")
                    )
                    .update()
                    .where(sa.column("id") == eid)
                    .values(category=data.category)
                )
            write_history(
                c,
                iid,
                req.state.actor,
                "evidence",
                f"Kanıt eklendi: {data.label}"
                + (f" (olay #{data.raw_id})" if data.raw_id else ""),
            )
            c.execute(
                cases.update().where(cases.c.id == iid).values(updated=sa.func.now())
            )
            req.state.target = f"#{iid} kanıt #{eid}"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(id=eid)

    @app.delete("/api/incidents/{iid}/evidence/{eid}")
    def remove_evidence(iid: int, eid: int, req: Request):
        with m.db.begin() as c:
            row = c.execute(
                sa.select(evidence).where(
                    evidence.c.id == eid, evidence.c.incident == iid
                )
            ).first()
            if not row or row.removed_at:
                raise HTTPException(404, "Kanıt bulunamadı")
            c.execute(
                evidence.update()
                .where(evidence.c.id == eid)
                .values(
                    removed_by=req.state.actor, removed_at=datetime.now(timezone.utc)
                )
            )
            write_history(
                c, iid, req.state.actor, "evidence", f"Kanıt kaldırıldı: {row.label}"
            )
            req.state.target = f"#{iid} kanıt #{eid}"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @app.post("/api/incidents/{iid}/alerts")
    def link_alert(iid: int, data: Link, req: Request):
        with m.db.begin() as c:
            lock(c)
            row = c.execute(sa.select(cases).where(cases.c.id == iid)).first()
            if not row or row.parent:
                raise HTTPException(404, "Vaka bulunamadı")
            if data.alert == iid:
                raise HTTPException(422, "Vaka kendisine bağlanamaz")
            adopt(c, iid, data.alert, req.state.actor)
            req.state.target = f"#{iid} ← #{data.alert}"
            m.record(c, req, 200)
        req.state.logged = True
        publish(m.cache)
        return {"ok": True}

    @app.get("/api/incidents/{iid}/report")
    def incident_report(iid: int, format: Literal["json", "pdf"] = "pdf"):
        from .pdf import render

        with m.db.connect() as c:
            data = detail_payload(c, iid)
        inc = data["incident"]
        headers = {
            "Content-Disposition": f'attachment; filename="CyberShield-incident-{inc["id"]}.{format}"'
        }
        if format == "json":
            return Response(
                json.dumps(data, default=str, ensure_ascii=False),
                media_type="application/json",
                headers=headers,
            )

        def fmt(v):
            if isinstance(v, datetime):
                return aware(v).strftime("%Y-%m-%d %H:%M UTC")
            return v or "—"

        sections = [
            dict(
                heading="Özet",
                paragraphs=[
                    f"Durum: {inc['state_label']} · Önem: {inc['severity']} · Risk: {data['risk']['score']}/100 ({data['risk']['category']['label']})",
                    f"Sorumlu: {inc['owner'] or 'Atanmamış'} · Alarm sayısı: {inc['alert_count']} · Değerlendirme: {inc['verdict'] or '—'}",
                    f"İlk görülme: {fmt(inc['first_seen'])} · Son görülme: {fmt(inc['last_seen'])}",
                    f"Çözüm özeti: {inc['resolution'] or '—'}",
                ],
            ),
            dict(
                heading="Risk bileşenleri",
                table=[["Etken", "Katkı", "Açıklama"]]
                + [
                    [x["factor"], x["value"], x["text"]]
                    for x in data["risk"]["components"]
                ],
            ),
            dict(
                heading="Alarmlar",
                table=[["#", "Kural", "Önem", "Güven", "Gözlem", "Açıklama"]]
                + [
                    [
                        a["id"],
                        a["title"],
                        a["severity"],
                        a.get("confidence"),
                        a["observed"],
                        (a.get("details") or {}).get("explanation", ""),
                    ]
                    for a in data["alerts"]
                ],
            ),
            dict(
                heading="MITRE ATT&CK eşlemesi (sezgisel)",
                table=[["Teknik", "Ad", "Taktik"]]
                + [[t["id"], t["name"], t["tactic"]] for t in data["mitre"]],
            ),
            dict(
                heading="Önerilen savunma adımları",
                paragraphs=[f"• {x}" for x in data["recommendations"]] or ["—"],
            ),
            dict(
                heading="Zaman çizelgesi",
                table=[["Zaman", "Tür", "Kişi", "Ayrıntı"]]
                + [
                    [fmt(t["at"]), t["kind"], t["actor"], t["text"]]
                    for t in data["timeline"]
                ],
            ),
            dict(
                heading="Yanıt eylemleri",
                table=[["#", "Eylem", "Hedef", "Durum", "Talep eden"]]
                + [
                    [x["id"], x["action"], x["target"], x["status"], x["requested_by"]]
                    for x in data["responses"]
                ],
            ),
            dict(
                heading="Kanıt olayları (en yeni 50)",
                table=[["Olay", "Zaman", "IP", "Hesap", "İşlem", "Sonuç"]]
                + [
                    [
                        x["raw_id"],
                        fmt(x["occurred_at"]),
                        x["src_ip"],
                        x["account"],
                        x["action"],
                        x["outcome"],
                    ]
                    for x in data["events"]
                ],
            ),
        ]
        pdf = render(
            f"Vaka #{inc['id']} · {inc['title']}",
            [
                f"Oluşturma: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
                f"Toplam kanıt olayı: {len(data['evidence'])}",
            ],
            sections,
        )
        return Response(pdf, media_type="application/pdf", headers=headers)

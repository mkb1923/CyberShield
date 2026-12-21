"""Incident investigation workspace (V9): checklist, comments, links, merge,
escalation, priority, tags, SLA and response metrics."""

from datetime import datetime, timedelta, timezone
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from .catalog import SEVERITIES, TERMINAL
from .schema_v3 import e
from .schema_v4 import alerts as alerts_v4, links as alert_links
from .schema_v9 import (
    assets,
    cases,
    incident_links,
    incident_tasks,
    settings,
    SLA_HOURS,
    PRIORITY,
)
from .engine import refresh
from .util import aware

Priority = Literal["P1", "P2", "P3", "P4"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class TaskIn(Strict):
    title: str = Field(min_length=2, max_length=200)


class TaskEdit(Strict):
    done: bool


class CommentIn(Strict):
    text: str = Field(min_length=1, max_length=4000)


class LinkIn(Strict):
    other: int = Field(gt=0)
    relation: Literal["related", "duplicate", "caused_by"] = "related"


class MergeIn(Strict):
    into: int = Field(gt=0)
    note: str = Field(min_length=3, max_length=1000)


class EscalateIn(Strict):
    reason: str = Field(min_length=3, max_length=1000)


class MetaIn(Strict):
    priority: Priority | None = None
    tags: list[str] | None = Field(None, max_length=20)


def sla_hours(c):
    return {**SLA_HOURS, **(c.scalar(sa.select(settings.c.sla_hours)) or {})}


def sla(row, hours, now=None):
    """SLA deadline and state for an incident row (mapping)."""
    now = now or datetime.now(timezone.utc)
    sev = row["severity_override"] or row["severity"] or "Orta"
    due = aware(row.get("sla_due")) or aware(row["first_seen"]) + timedelta(
        hours=hours.get(sev, 72)
    )
    done = row["status"] in TERMINAL
    end = aware(row.get("closed_at")) if done and row.get("closed_at") else now
    return dict(
        due=due,
        overdue=not done and now > due,
        breached=end > due,
        remaining_minutes=int((due - now).total_seconds() // 60) if not done else None,
    )


def workload(active):
    """Open incidents and overdue count per owner (unassigned = None)."""
    out = {}
    for r, s in active:
        w = out.setdefault(r["owner"], dict(owner=r["owner"], active=0, overdue=0))
        w["active"] += 1
        w["overdue"] += 1 if s["overdue"] else 0
    return sorted(out.values(), key=lambda x: (-x["active"], x["owner"] or ""))


def top(c, iid, lock=False):
    q = sa.select(cases).where(cases.c.id == iid)
    row = c.execute(q.with_for_update() if lock else q).mappings().first()
    if not row:
        raise HTTPException(404, "Vaka bulunamadı")
    if row["parent"]:
        raise HTTPException(409, f"Bu vaka #{row['parent']} altında birleştirildi")
    return row


def register(m):
    from .incidents import write_history, adopt, lock

    def audit(c, req, iid, text, category="incident", changes=None):
        req.state.target = f"#{iid} {text}"[:500]
        req.state.category = category
        req.state.resource = f"incident:{iid}"
        req.state.changes = changes
        m.record(c, req, 200)
        req.state.logged = True

    @m.app.get("/api/incidents/{iid}/workspace")
    def workspace(iid: int):
        with m.db.connect() as c:
            row = (
                c.execute(sa.select(cases).where(cases.c.id == iid)).mappings().first()
            )
            if not row:
                raise HTTPException(404, "Vaka bulunamadı")
            hours = sla_hours(c)
            tasks = [
                dict(x)
                for x in c.execute(
                    sa.select(incident_tasks)
                    .where(incident_tasks.c.incident == iid)
                    .order_by(incident_tasks.c.position, incident_tasks.c.id)
                ).mappings()
            ]
            other = sa.case(
                (incident_links.c.incident == iid, incident_links.c.other),
                else_=incident_links.c.incident,
            )
            linked = [
                dict(x)
                for x in c.execute(
                    sa.select(
                        incident_links.c.id,
                        incident_links.c.relation,
                        other.label("other"),
                        cases.c.title,
                        cases.c.status,
                        cases.c.severity,
                    )
                    .join(cases, cases.c.id == other)
                    .where(
                        sa.or_(
                            incident_links.c.incident == iid,
                            incident_links.c.other == iid,
                        )
                    )
                ).mappings()
            ]
            groups = row["groups"] or []
            entities = {
                d: {v for dd, v in groups if dd == d}
                for d in ("src_ip", "account", "host")
            }
            values = {v.lower() for vs in entities.values() for v in vs if v}
            related_assets = (
                [
                    dict(x)
                    for x in c.execute(
                        sa.select(
                            assets.c.id,
                            assets.c.name,
                            assets.c.kind,
                            assets.c.value,
                            assets.c.criticality,
                            assets.c.category,
                        ).where(sa.func.lower(assets.c.value).in_(values))
                    ).mappings()
                ]
                if values
                else []
            )
            activity = []
            if entities["account"]:
                activity = [
                    dict(x, src_ip=str(x["src_ip"]) if x["src_ip"] else None)
                    for x in c.execute(
                        sa.select(
                            e.c.raw_id,
                            e.c.occurred_at,
                            e.c.account,
                            e.c.action,
                            e.c.outcome,
                            e.c.src_ip,
                            e.c.host,
                        )
                        .where(e.c.account.in_(entities["account"]))
                        .order_by(e.c.occurred_at.desc())
                        .limit(50)
                    ).mappings()
                ]
            first_event = c.scalar(
                sa.select(sa.func.min(e.c.occurred_at))
                .select_from(
                    alert_links.join(e, e.c.raw_id == alert_links.c.raw_id).join(
                        cases, cases.c.id == alert_links.c.alert_id
                    )
                )
                .where(sa.or_(cases.c.id == iid, cases.c.parent == iid))
            )
            detected = c.scalar(
                sa.select(sa.func.min(alerts_v4.c.occurred_at))
                .join(cases, cases.c.id == alerts_v4.c.id)
                .where(sa.or_(cases.c.id == iid, cases.c.parent == iid))
            )
            from .schema_v8 import alerts as a8

            first_detected = c.scalar(
                sa.select(sa.func.min(a8.c.detected_at))
                .join(cases, cases.c.id == a8.c.id)
                .where(sa.or_(cases.c.id == iid, cases.c.parent == iid))
            )
            from .playbooks import suggestions

            playbooks = suggestions(c, row)
        first_event = aware(first_event) or aware(detected)
        metrics = dict(
            time_to_detect_minutes=round(
                (aware(first_detected) - first_event).total_seconds() / 60, 1
            )
            if first_detected and first_event
            else None,
            time_to_acknowledge_minutes=round(
                (
                    aware(row["acknowledged_at"]) - aware(row["first_seen"])
                ).total_seconds()
                / 60,
                1,
            )
            if row["acknowledged_at"]
            else None,
            time_to_close_minutes=round(
                (aware(row["closed_at"]) - aware(row["first_seen"])).total_seconds()
                / 60,
                1,
            )
            if row["closed_at"]
            else None,
        )
        return dict(
            priority=row["priority"],
            tags=row["tags"] or [],
            escalated=row["escalated"],
            merged_into=row["merged_into"] or row["parent"],
            sla=sla(row, hours),
            tasks=tasks,
            links=linked,
            assets=related_assets,
            activity=activity,
            metrics=metrics,
            playbooks=playbooks,
        )

    @m.app.post("/api/incidents/{iid}/tasks")
    def add_task(iid: int, data: TaskIn, req: Request):
        with m.db.begin() as c:
            top(c, iid)
            pos = c.scalar(
                sa.select(sa.func.count()).where(incident_tasks.c.incident == iid)
            )
            tid = c.execute(
                incident_tasks.insert()
                .values(incident=iid, title=data.title, position=pos)
                .returning(incident_tasks.c.id)
            ).scalar()
            write_history(
                c, iid, req.state.actor, "task", f"Kontrol adımı eklendi: {data.title}"
            )
            audit(c, req, iid, f"görev {tid} eklendi")
        return dict(id=tid)

    @m.app.patch("/api/incidents/{iid}/tasks/{tid}")
    def edit_task(iid: int, tid: int, data: TaskEdit, req: Request):
        with m.db.begin() as c:
            top(c, iid)
            row = c.execute(
                sa.select(incident_tasks).where(
                    incident_tasks.c.id == tid, incident_tasks.c.incident == iid
                )
            ).first()
            if not row:
                raise HTTPException(404, "Görev bulunamadı")
            c.execute(
                incident_tasks.update()
                .where(incident_tasks.c.id == tid)
                .values(
                    done=data.done,
                    done_by=req.state.actor if data.done else None,
                    done_at=datetime.now(timezone.utc) if data.done else None,
                )
            )
            write_history(
                c,
                iid,
                req.state.actor,
                "task",
                f"{'Tamamlandı' if data.done else 'Yeniden açıldı'}: {row.title}",
            )
            audit(c, req, iid, f"görev {tid} done={data.done}")
        return {"ok": True}

    @m.app.post("/api/incidents/{iid}/comments")
    def comment(iid: int, data: CommentIn, req: Request):
        with m.db.begin() as c:
            top(c, iid)
            write_history(c, iid, req.state.actor, "comment", data.text)
            c.execute(
                cases.update().where(cases.c.id == iid).values(updated=sa.func.now())
            )
            audit(c, req, iid, "iç yorum")
        return {"ok": True}

    @m.app.post("/api/incidents/{iid}/links")
    def link(iid: int, data: LinkIn, req: Request):
        if data.other == iid:
            raise HTTPException(422, "Vaka kendisine bağlanamaz")
        with m.db.begin() as c:
            top(c, iid)
            top(c, data.other)
            a, b = sorted((iid, data.other))
            try:
                with c.begin_nested():
                    lid = c.execute(
                        incident_links.insert()
                        .values(
                            incident=a,
                            other=b,
                            relation=data.relation,
                            created_by=req.state.actor,
                        )
                        .returning(incident_links.c.id)
                    ).scalar()
            except sa.exc.IntegrityError:
                raise HTTPException(409, "Bu vakalar zaten ilişkili")
            for x, y in ((iid, data.other), (data.other, iid)):
                write_history(
                    c,
                    x,
                    req.state.actor,
                    "link",
                    f"#{y} ile ilişkilendirildi ({data.relation})",
                )
            audit(c, req, iid, f"#{data.other} ile ilişki")
        return dict(id=lid)

    @m.app.delete("/api/incidents/{iid}/links/{lid}")
    def unlink(iid: int, lid: int, req: Request):
        with m.db.begin() as c:
            if not c.execute(
                incident_links.delete().where(
                    incident_links.c.id == lid,
                    sa.or_(
                        incident_links.c.incident == iid, incident_links.c.other == iid
                    ),
                )
            ).rowcount:
                raise HTTPException(404, "İlişki bulunamadı")
            write_history(c, iid, req.state.actor, "link", f"İlişki {lid} kaldırıldı")
            audit(c, req, iid, f"ilişki {lid} kaldırıldı")
        return {"ok": True}

    @m.app.post("/api/incidents/{iid}/merge")
    def merge(iid: int, data: MergeIn, req: Request):
        """Merge this incident into another active incident (safe: no data is deleted)."""
        if data.into == iid:
            raise HTTPException(422, "Vaka kendisiyle birleştirilemez")
        with m.db.begin() as c:
            lock(c)
            src, dst = top(c, iid, True), top(c, data.into, True)
            if src["status"] in TERMINAL or dst["status"] in TERMINAL:
                raise HTTPException(409, "Yalnız açık vakalar birleştirilebilir")
            adopt(c, data.into, iid, req.state.actor)
            c.execute(
                cases.update().where(cases.c.id == iid).values(merged_into=data.into)
            )
            write_history(
                c,
                data.into,
                req.state.actor,
                "merge",
                f"#{iid} birleştirildi: {data.note}",
            )
            audit(c, req, iid, f"→ #{data.into} birleştirildi")
        from .operations import publish

        publish(m.cache)
        return dict(into=data.into)

    @m.app.post("/api/incidents/{iid}/escalate")
    def escalate(iid: int, data: EscalateIn, req: Request):
        with m.db.begin() as c:
            row = top(c, iid, True)
            if row["status"] in TERMINAL:
                raise HTTPException(409, "Kapalı vaka yükseltilemez")
            current = row["severity_override"] or row["severity"] or "Orta"
            new_sev = SEVERITIES[min(3, SEVERITIES.index(current) + 1)]
            prio = PRIORITY[new_sev]
            c.execute(
                cases.update()
                .where(cases.c.id == iid)
                .values(
                    escalated=cases.c.escalated + 1,
                    severity_override=new_sev,
                    priority=prio,
                    updated=sa.func.now(),
                )
            )
            refresh(c, iid)
            write_history(
                c,
                iid,
                req.state.actor,
                "escalation",
                f"Yükseltildi: {current} → {new_sev}, {prio}. Gerekçe: {data.reason}",
            )
            from .notify import notify_members

            notify_members(
                c,
                iid,
                f"Vaka #{iid} yükseltildi ({new_sev}): {data.reason}"[:300],
                roles=("Admin",),
                severity=new_sev,
                event="escalation",
            )
            audit(
                c,
                req,
                iid,
                f"yükseltme {current}→{new_sev}",
                changes=dict(
                    before=dict(severity=current, priority=row["priority"]),
                    after=dict(severity=new_sev, priority=prio),
                ),
            )
        return dict(severity=new_sev, priority=prio)

    @m.app.patch("/api/incidents/{iid}/meta")
    def meta(iid: int, data: MetaIn, req: Request):
        values = {}
        if data.priority:
            values["priority"] = data.priority
        if data.tags is not None:
            values["tags"] = sorted(
                {t.strip().lower()[:40] for t in data.tags if t.strip()}
            )
        if not values:
            raise HTTPException(422, "Değişiklik yok")
        with m.db.begin() as c:
            row = top(c, iid, True)
            c.execute(
                cases.update()
                .where(cases.c.id == iid)
                .values(updated=sa.func.now(), **values)
            )
            write_history(
                c,
                iid,
                req.state.actor,
                "meta",
                ", ".join(f"{k}: {v}" for k, v in values.items()),
            )
            audit(
                c,
                req,
                iid,
                "öncelik/etiket",
                changes=dict(before={k: row[k] for k in values}, after=values),
            )
        return values

    @m.app.get("/api/sla")
    def sla_overview():
        now = datetime.now(timezone.utc)
        with m.db.connect() as c:
            hours = sla_hours(c)
            rows = (
                c.execute(
                    sa.select(cases).where(
                        cases.c.parent.is_(None),
                        cases.c.first_seen >= now - timedelta(days=90),
                    )
                )
                .mappings()
                .all()
            )
        active = [(r, sla(r, hours, now)) for r in rows if r["status"] not in TERMINAL]
        closed = [(r, sla(r, hours, now)) for r in rows if r["status"] in TERMINAL]
        return dict(
            hours=hours,
            overdue=[
                dict(
                    id=r["id"],
                    title=r["title"],
                    severity=r["severity_override"] or r["severity"],
                    owner=r["owner"],
                    due=s["due"],
                )
                for r, s in active
                if s["overdue"]
            ][:50],
            active=len(active),
            overdue_count=sum(1 for _, s in active if s["overdue"]),
            closed=len(closed),
            closed_within_sla=sum(1 for _, s in closed if not s["breached"]),
            compliance=round(
                100 * sum(1 for _, s in closed if not s["breached"]) / len(closed), 1
            )
            if closed
            else None,
            workload=workload(active),
        )

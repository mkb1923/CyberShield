"""V10 investigation workbench, approval governance, evidence store and
compliance workspace (migration 014).

* Entity graphs and handover summaries are built only from stored evidence:
  events linked to the incident's alerts, its tasks, notes and history. No
  relationship is inferred from data the platform does not hold.
* Evidence files are stored as opaque bytes with their SHA-256. They are never
  parsed, rendered or executed by the server, and are always downloaded as
  ``application/octet-stream`` attachments. Every download is recorded.
* Approval governance: optional separation of duties (the requester cannot
  approve), approval expiry, an approval inbox and a review-due list.
* The compliance workspace records owner, status, review date, notes,
  evidence references and remediation tasks per mapped control. It is a
  self-assessment aid, not a certification or audit opinion.
"""

import csv
import io
import json
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

C = sa.Column
S = sa.String
T = sa.DateTime(timezone=True)
meta = sa.MetaData()


def org_col():
    return C("org_id", sa.Integer, nullable=False, server_default="1")


reviews = sa.Table(
    "incident_reviews",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("incident", sa.Integer, nullable=False),
    C("status", S(10), nullable=False),
    C("summary", sa.Text),
    C("root_cause", sa.Text),
    C("detection_gap", sa.Text),
    C("went_well", sa.Text),
    C("improvements", sa.Text),
    C("actions", sa.JSON, nullable=False),
    C("author", S(60), nullable=False),
    C("updated_at", T, nullable=False),
    sa.UniqueConstraint("org_id", "incident", name="ux_incident_reviews"),
)
files = sa.Table(
    "evidence_files",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("incident", sa.Integer, nullable=False, index=True),
    C("name", S(200), nullable=False),
    C("media_type", S(100), nullable=False),
    C("size", sa.Integer, nullable=False),
    C("sha256", S(64), nullable=False),
    C("category", S(30), nullable=False),
    C("description", S(500)),
    C("content", sa.LargeBinary, nullable=False),
    C("added_by", S(60), nullable=False),
    C("added_at", T, nullable=False),
    C("removed_by", S(60)),
    C("removed_at", T),
)
access = sa.Table(
    "evidence_access",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("file", sa.Integer, nullable=False, index=True),
    C("actor", S(60), nullable=False),
    C("action", S(20), nullable=False),
    C("at", T, nullable=False),
)
verifications = sa.Table(
    "audit_verifications",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("at", T, nullable=False, index=True),
    C("intact", sa.Boolean, nullable=False),
    C("checked", sa.Integer, nullable=False),
    C("broken_at", sa.BigInteger),
    C("head", S(64)),
    C("trigger", S(20), nullable=False),
    C("actor", S(60)),
)
records = sa.Table(
    "compliance_records",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("control", S(40), nullable=False),
    C("owner", S(100)),
    C("status", S(20), nullable=False),
    C("review_due", sa.Date),
    C("notes", sa.Text),
    C("evidence", sa.JSON, nullable=False),
    C("updated_by", S(60), nullable=False),
    C("updated_at", T, nullable=False),
    sa.UniqueConstraint("org_id", "control", name="ux_compliance_records"),
)
tasks = sa.Table(
    "compliance_tasks",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("control", S(40), nullable=False, index=True),
    C("title", S(200), nullable=False),
    C("owner", S(100)),
    C("due", sa.Date),
    C("state", S(10), nullable=False),
    C("created_by", S(60), nullable=False),
    C("created_at", T, nullable=False),
    C("done_at", T),
)
versions = sa.Table(
    "playbook_versions",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("playbook", sa.Integer, nullable=False, index=True),
    C("version", sa.Integer, nullable=False),
    C("name", S(100), nullable=False),
    C("description", S(500)),
    C("trigger", sa.JSON, nullable=False),
    C("steps", sa.JSON, nullable=False),
    C("enabled", sa.Boolean, nullable=False),
    C("saved_by", S(60), nullable=False),
    C("saved_at", T, nullable=False),
    sa.UniqueConstraint("playbook", "version", name="ux_playbook_versions"),
)
TABLES = [
    "incident_reviews",
    "evidence_files",
    "evidence_access",
    "audit_verifications",
    "compliance_records",
    "compliance_tasks",
    "playbook_versions",
]

CATEGORIES = (
    "log",
    "network",
    "endpoint",
    "identity",
    "email",
    "malware_sample",
    "document",
    "screenshot",
    "other",
)
MAX_FILE = 5 * 1024 * 1024
DEFAULTS = dict(separation_of_duties=False, approval_hours=24, review_days=90)


def now():
    return datetime.now(timezone.utc)


def aware(v):
    if isinstance(v, datetime) and v.tzinfo is None:
        return v.replace(tzinfo=timezone.utc)
    return v


def row_dict(row, drop=()):
    return {k: aware(v) for k, v in row._mapping.items() if k not in drop}


# --- Governance settings ------------------------------------------------------
class Governance(BaseModel):
    model_config = ConfigDict(extra="forbid")
    separation_of_duties: bool = False
    approval_hours: int = Field(24, ge=1, le=168)
    review_days: int = Field(90, ge=30, le=365)


_gov = sa.table("settings", sa.column("governance", sa.JSON))


def governance(c):
    value = c.scalar(sa.select(_gov.c.governance).limit(1))
    return Governance.model_validate(
        {**DEFAULTS, **{k: v for k, v in (value or {}).items() if k != "stop"}}
    )


def approval_started(run):
    """When the run's current approval wait began (latest 'waiting' entry)."""
    for entry in reversed(run.log or []):
        if entry.get("result") == "waiting" and entry.get("step") == run.position:
            try:
                return aware(datetime.fromisoformat(entry["at"]))
            except (KeyError, TypeError, ValueError):
                return None
    return None


def check_approval(c, run, actor):
    """Raises unless ``actor`` may approve ``run`` now. Expired waits fail the
    run (it can be retried, which starts a new approval wait)."""
    g = governance(c)
    if g.separation_of_duties and actor == run.started_by:
        raise HTTPException(
            403, "Görevler ayrılığı: çalıştırmayı başlatan kişi onaylayamaz"
        )
    began = approval_started(run)
    if began and now() - began > timedelta(hours=g.approval_hours):
        return False
    return True


def check_response_approval(c, row, actor):
    g = governance(c)
    if g.separation_of_duties and actor == row.requested_by:
        raise HTTPException(403, "Görevler ayrılığı: isteyen kişi onaylayamaz")


def save_version(c, pid, values, actor):
    last = c.scalar(
        sa.select(sa.func.max(versions.c.version)).where(versions.c.playbook == pid)
    )
    c.execute(
        versions.insert().values(
            playbook=pid,
            version=(last or 0) + 1,
            name=values["name"],
            description=values.get("description"),
            trigger=values["trigger"],
            steps=values["steps"],
            enabled=values["enabled"],
            saved_by=actor,
            saved_at=now(),
        )
    )
    return (last or 0) + 1


# --- Workbench ----------------------------------------------------------------
def incident_events(c, top, limit=2000):
    from .incidents import members
    from .schema_v3 import e
    from .schema_v4 import links

    group = members(c, top)
    ids = [a.id for a in group]
    rows = c.execute(
        sa.select(
            e.c.raw_id,
            e.c.occurred_at,
            e.c.src_ip,
            e.c.account,
            e.c.host,
            links.c.alert_id,
            e.c.action,
            e.c.outcome,
        )
        .join(links, links.c.raw_id == e.c.raw_id)
        .where(links.c.alert_id.in_(ids))
        .order_by(e.c.occurred_at, e.c.raw_id, links.c.alert_id)
        .limit(limit)
    ).all()
    return group, rows


def entity_graph(c, top):
    group, rows = incident_events(c, top)
    nodes, edges = {}, {}

    def node(kind, value, at):
        key = f"{kind}:{value}"
        n = nodes.setdefault(
            key, dict(id=key, kind=kind, value=value, events=set(), first=at, last=at)
        )
        n["first"], n["last"] = min(n["first"], at), max(n["last"], at)
        return key

    for x in rows:
        at = aware(x.occurred_at)
        present = [
            node(k, v, at)
            for k, v in (("account", x.account), ("ip", x.src_ip), ("host", x.host))
            if v
        ]
        alert = node("alert", str(x.alert_id), at)
        for key in present:
            nodes[key]["events"].add(x.raw_id)
            pair = (alert, key)
            edges.setdefault(pair, set()).add(x.raw_id)
        nodes[alert]["events"].add(x.raw_id)
        for i, a in enumerate(present):
            for b in present[i + 1 :]:
                edges.setdefault(tuple(sorted((a, b))), set()).add(x.raw_id)
    rules = {str(a.id): a.rule for a in group}
    timeline = {}
    for x in rows:
        item = timeline.setdefault(
            x.raw_id,
            dict(
                raw_id=x.raw_id,
                at=aware(x.occurred_at),
                account=x.account,
                host=x.host,
                src_ip=str(x.src_ip) if x.src_ip else None,
                action=x.action,
                outcome=x.outcome,
                detections=[],
            ),
        )
        item["detections"].append(
            dict(alert_id=x.alert_id, rule=rules.get(str(x.alert_id)))
        )
    out_nodes = []
    for n in nodes.values():
        ev = sorted(n.pop("events"))
        if n["kind"] == "alert":
            n["rule"] = rules.get(n["value"])
        out_nodes.append(dict(n, event_count=len(ev)))
    out_edges = [
        dict(
            source=a,
            target=b,
            event_count=len(ev),
            evidence=sorted(ev)[:20],
            relation="observed_in_alert" if a.startswith("alert:") else "same_event",
        )
        for (a, b), ev in edges.items()
    ]
    return dict(
        incident=top,
        observed=list(timeline.values())[:100],
        observed_truncated=len(timeline) > 100 or len(rows) >= 2000,
        nodes=sorted(out_nodes, key=lambda n: (n["kind"], n["value"])),
        edges=sorted(out_edges, key=lambda e: (-e["event_count"], e["source"])),
        events_considered=len(rows),
        truncated=len(rows) >= 2000,
        basis="Yalnız vakanın uyarılarına bağlı saklanan olaylar; çıkarım yapılmaz.",
    )


def handover(c, top, actor):
    from .incidents import detail_payload
    from .schema_v9 import cases

    d = detail_payload(c, top)
    inc = c.execute(sa.select(cases).where(cases.c.id == top)).mappings().one()
    from .schema_v9 import incident_tasks

    open_tasks = [
        dict(id=t.id, title=t.title, assignee=getattr(t, "assignee", None))
        for t in c.execute(
            sa.select(incident_tasks).where(
                incident_tasks.c.incident == top, incident_tasks.c.done.is_(False)
            )
        )
    ]
    graph = entity_graph(c, top)
    top_entities = [
        dict(kind=n["kind"], value=n["value"], events=n["event_count"])
        for n in sorted(graph["nodes"], key=lambda n: -n["event_count"])
        if n["kind"] != "alert"
    ][:8]
    from .schema_v9 import playbook_runs

    waiting = c.scalar(
        sa.select(sa.func.count()).where(
            playbook_runs.c.incident == top,
            playbook_runs.c.status == "waiting_approval",
        )
    )
    notes = [h for h in d["history"] if h.get("kind") in ("comment", "note")][:5]
    summary = dict(
        incident=top,
        title=inc.get("title"),
        status=inc["status"],
        severity=inc.get("severity"),
        owner=inc.get("owner"),
        alerts=len(d["alerts"]),
        evidence_events=len(d["evidence"]),
        open_tasks=open_tasks,
        pending_approvals=waiting or 0,
        top_entities=top_entities,
        recent_notes=[
            dict(at=n.get("at"), actor=n.get("actor"), text=n.get("detail"))
            for n in notes
        ],
        prepared_by=actor,
        prepared_at=now(),
    )
    lines = [
        f"# Devir özeti · Vaka #{top}",
        f"Durum: {summary['status']} · Önem: {summary['severity'] or '-'} · Sahip: {summary['owner'] or '-'}",
        f"Uyarı: {summary['alerts']} · Kanıt olayı: {summary['evidence_events']} · Bekleyen onay: {summary['pending_approvals']}",
        "",
        "## Açık görevler",
        *([f"- {t['title']}" for t in open_tasks] or ["- (yok)"]),
        "",
        "## Öne çıkan varlıklar (saklanan olaylardan)",
        *(
            [f"- {x['kind']}: {x['value']} ({x['events']} olay)" for x in top_entities]
            or ["- (yok)"]
        ),
        "",
        "## Son notlar",
        *(
            [f"- {n['actor']}: {n['text']}" for n in summary["recent_notes"]]
            or ["- (yok)"]
        ),
        "",
        f"Hazırlayan: {actor} · {summary['prepared_at']:%Y-%m-%d %H:%M} UTC",
    ]
    summary["markdown"] = "\n".join(lines)
    return summary


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Literal["draft", "final"] = "draft"
    summary: str = Field("", max_length=4000)
    root_cause: str = Field("", max_length=4000)
    detection_gap: str = Field("", max_length=4000)
    went_well: str = Field("", max_length=4000)
    improvements: str = Field("", max_length=4000)
    actions: list[str] = Field(default_factory=list, max_length=30)


# --- Compliance ---------------------------------------------------------------
class RecordIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    owner: str = Field("", max_length=100)
    status: Literal["not_started", "in_progress", "implemented", "not_applicable"]
    review_due: date | None = None
    notes: str = Field("", max_length=4000)
    evidence: list[str] = Field(default_factory=list, max_length=20)


class TaskIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=3, max_length=200)
    owner: str = Field("", max_length=100)
    due: date | None = None


class TaskPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["open", "done"]


def workspace(c):
    from .compliance import CONTROLS, DISCLAIMER

    today = date.today()
    recs = {x.control: row_dict(x) for x in c.execute(sa.select(records))}
    todo = {}
    for t in c.execute(sa.select(tasks).order_by(tasks.c.id)):
        d = row_dict(t)
        d["overdue"] = bool(t.state == "open" and t.due and t.due < today)
        todo.setdefault(t.control, []).append(d)
    items = []
    for ctl in CONTROLS:
        rec = recs.get(ctl["id"])
        items.append(
            dict(
                ctl,
                record=rec,
                review_overdue=bool(
                    rec and rec["review_due"] and rec["review_due"] < today
                ),
                tasks=todo.get(ctl["id"], []),
            )
        )
    return dict(disclaimer=DISCLAIMER, controls=items)


def export_rows(ws):
    for ctl in ws["controls"]:
        rec = ctl["record"] or {}
        yield dict(
            control=ctl["id"],
            title=ctl["title"],
            iso27001=" ".join(ctl["iso"]),
            nist_csf=" ".join(ctl["nist"]),
            cis=" ".join(ctl["cis"]),
            privacy=" ".join(ctl.get("privacy", [])),
            platform_capability=ctl["status"],
            org_status=rec.get("status", "not_started"),
            owner=rec.get("owner") or "",
            review_due=str(rec.get("review_due") or ""),
            evidence="; ".join(rec.get("evidence") or []),
            open_tasks=sum(1 for t in ctl["tasks"] if t["state"] == "open"),
            notes=(rec.get("notes") or "").replace("\n", " "),
        )


def due_reviews(c):
    """Review tasks that are due: compliance reviews and remediation, playbooks
    not reviewed within ``review_days`` and closed incidents without a final
    post-incident review."""
    from .catalog import TERMINAL
    from .schema_v8 import cases
    from .schema_v9 import playbooks

    g = governance(c)
    today = date.today()
    soon = today + timedelta(days=7)
    out = []
    for x in c.execute(
        sa.select(records.c.control, records.c.owner, records.c.review_due).where(
            records.c.review_due.is_not(None), records.c.review_due <= soon
        )
    ):
        out.append(
            dict(
                kind="compliance_review",
                ref=x.control,
                owner=x.owner,
                due=x.review_due,
                overdue=x.review_due < today,
            )
        )
    for x in c.execute(
        sa.select(tasks).where(
            tasks.c.state == "open", tasks.c.due.is_not(None), tasks.c.due <= soon
        )
    ):
        out.append(
            dict(
                kind="remediation_task",
                ref=x.id,
                title=x.title,
                owner=x.owner,
                due=x.due,
                overdue=x.due < today,
            )
        )
    cutoff = now() - timedelta(days=g.review_days)
    latest = (
        sa.select(versions.c.playbook, sa.func.max(versions.c.saved_at).label("at"))
        .group_by(versions.c.playbook)
        .subquery()
    )
    for x in c.execute(
        sa.select(playbooks.c.id, playbooks.c.name, playbooks.c.updated_at, latest.c.at)
        .outerjoin(latest, latest.c.playbook == playbooks.c.id)
        .where(playbooks.c.enabled)
    ):
        at = aware(x.at or x.updated_at)
        if at and at < cutoff:
            out.append(
                dict(
                    kind="playbook_review",
                    ref=x.id,
                    title=x.name,
                    due=(at + timedelta(days=g.review_days)).date(),
                    overdue=True,
                )
            )
    final = sa.select(reviews.c.incident).where(reviews.c.status == "final")
    for x in c.execute(
        sa.select(cases.c.id, cases.c.updated)
        .where(
            cases.c.status.in_(TERMINAL),
            cases.c.parent.is_(None),
            cases.c.id.not_in(final),
        )
        .order_by(cases.c.id.desc())
        .limit(50)
    ):
        out.append(dict(kind="post_incident_review", ref=x.id, overdue=False))
    return sorted(out, key=lambda x: (not x.get("overdue"), str(x.get("due") or "")))


# --- Scheduled audit verification ----------------------------------------------
def scheduled_verification(db, org_ids, scope, every=timedelta(hours=24)):
    """Worker housekeeping: verify each organization's audit chain once a day
    and keep the result. A broken chain notifies the organization's admins."""
    if db.dialect.name != "postgresql":
        return 0
    from .maintenance import audit_verify
    from .notify import notify_members

    done = 0
    for org in org_ids(db):
        with scope(org), db.begin() as c:
            last = c.scalar(sa.select(sa.func.max(verifications.c.at)))
            if last and now() - aware(last) < every:
                continue
            out = audit_verify(c, org)
            c.execute(
                verifications.insert().values(
                    at=now(),
                    intact=out["intact"],
                    checked=out["checked"] or 0,
                    broken_at=out["broken_at"],
                    head=out["head"],
                    trigger="scheduled",
                )
            )
            if not out["intact"]:
                notify_members(
                    c,
                    None,
                    f"Denetim kaydı zinciri bozuk (sıra {out['broken_at']})",
                    roles=["Admin"],
                    severity="Kritik",
                    event="system",
                )
            done += 1
    return done


def register(m):
    from .schema_v8 import cases

    def top_of(c, iid):
        row = c.execute(
            sa.select(cases.c.id, cases.c.parent).where(cases.c.id == iid)
        ).first()
        if not row:
            raise HTTPException(404, "Vaka bulunamadı")
        return row.parent or row.id

    def audit(c, req, target, category):
        req.state.target, req.state.category = target, category
        m.record(c, req, 200)
        req.state.logged = True

    # Governance ------------------------------------------------------------
    @m.app.get("/api/governance")
    def get_governance():
        with m.db.connect() as c:
            return dict(governance(c).model_dump(), defaults=DEFAULTS)

    @m.app.put("/api/governance")
    def put_governance(data: Governance, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            stored = c.scalar(sa.select(_gov.c.governance)) or {}
            c.execute(_gov.update().values(governance={**stored, **data.model_dump()}))
            audit(c, req, json.dumps(data.model_dump()), "settings")
        return data.model_dump()

    @m.app.get("/api/approvals")
    def approvals(req: Request):
        from .schema_v8 import actions
        from .schema_v9 import playbook_runs, playbooks

        user = req.state.user
        with m.db.connect() as c:
            g = governance(c)
            items = []
            for run in c.execute(
                sa.select(playbook_runs, playbooks.c.name)
                .join(playbooks, playbooks.c.id == playbook_runs.c.playbook)
                .where(playbook_runs.c.status == "waiting_approval")
                .order_by(playbook_runs.c.id)
            ):
                began = approval_started(run)
                expires = began + timedelta(hours=g.approval_hours) if began else None
                items.append(
                    dict(
                        kind="playbook",
                        id=run.id,
                        title=run.name,
                        incident=run.incident,
                        requested_by=run.started_by,
                        requested_at=began,
                        expires_at=expires,
                        expired=bool(expires and expires < now()),
                        can_approve=user["role"] == "Admin"
                        and not (
                            g.separation_of_duties and run.started_by == user["name"]
                        ),
                    )
                )
            for a in c.execute(
                sa.select(actions)
                .where(actions.c.status == "pending_approval")
                .order_by(actions.c.id)
            ):
                items.append(
                    dict(
                        kind="response",
                        id=a.id,
                        title=a.action,
                        incident=a.incident,
                        target=a.target,
                        requested_by=a.requested_by,
                        requested_at=aware(a.requested_at),
                        expires_at=None,
                        expired=False,
                        can_approve=user["role"] == "Admin"
                        and not (
                            g.separation_of_duties and a.requested_by == user["name"]
                        ),
                    )
                )
        return dict(items=items, governance=g.model_dump())

    @m.app.get("/api/reviews/due")
    def reviews_due():
        with m.db.connect() as c:
            return dict(items=due_reviews(c))

    @m.app.get("/api/playbooks/{pid}/versions")
    def playbook_versions(pid: int):
        with m.db.connect() as c:
            rows = c.execute(
                sa.select(versions)
                .where(versions.c.playbook == pid)
                .order_by(versions.c.version.desc())
            ).all()
        return [row_dict(x) for x in rows]

    # Workbench ---------------------------------------------------------------
    @m.app.get("/api/incidents/{iid}/graph")
    def graph(iid: int):
        with m.db.connect() as c:
            return entity_graph(c, top_of(c, iid))

    @m.app.get("/api/incidents/{iid}/handover")
    def handover_route(iid: int, req: Request, format: Literal["json", "md"] = "json"):
        with m.db.connect() as c:
            out = handover(c, top_of(c, iid), req.state.actor)
        if format == "md":
            return Response(
                out["markdown"],
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="handover-{out["incident"]}.md"'
                },
            )
        return out

    @m.app.get("/api/incidents/{iid}/review")
    def get_review(iid: int):
        with m.db.connect() as c:
            top = top_of(c, iid)
            row = c.execute(sa.select(reviews).where(reviews.c.incident == top)).first()
        return dict(incident=top, review=row_dict(row) if row else None)

    @m.app.put("/api/incidents/{iid}/review")
    def put_review(iid: int, data: ReviewIn, req: Request):
        from .catalog import TERMINAL
        from .incidents import write_history

        with m.db.begin() as c:
            top = top_of(c, iid)
            status = c.scalar(sa.select(cases.c.status).where(cases.c.id == top))
            if data.status == "final" and status not in TERMINAL:
                raise HTTPException(
                    409, "Son inceleme yalnız çözülmüş veya kapalı vakada"
                )
            current = c.execute(
                sa.select(reviews.c.status)
                .where(reviews.c.incident == top)
                .with_for_update()
            ).first()
            if current and current.status == "final":
                raise HTTPException(
                    409, "Son haline getirilmiş inceleme değiştirilemez"
                )
            values = dict(data.model_dump(), author=req.state.actor, updated_at=now())
            if current:
                c.execute(
                    reviews.update().where(reviews.c.incident == top).values(**values)
                )
            else:
                c.execute(reviews.insert().values(incident=top, **values))
            write_history(
                c,
                top,
                req.state.actor,
                "review",
                f"Olay sonrası inceleme: {data.status}",
            )
            audit(c, req, f"incident {top} review {data.status}", "incident")
        return dict(incident=top, status=data.status)

    # Evidence store ------------------------------------------------------------
    @m.app.post("/api/incidents/{iid}/evidence/files", status_code=201)
    async def upload(
        iid: int,
        req: Request,
        name: str,
        category: Literal[CATEGORIES] = "other",  # type: ignore[valid-type]
        description: str = "",
    ):
        import re

        from starlette.concurrency import run_in_threadpool

        if not re.fullmatch(r"[\w .()@+-]{1,200}", name) or name.startswith("."):
            raise HTTPException(422, "Dosya adı geçersiz")
        if len(description) > 500:
            raise HTTPException(422, "Açıklama en fazla 500 karakter")
        body = bytearray()
        async for chunk in req.stream():
            if len(body) + len(chunk) > MAX_FILE:
                raise HTTPException(413, "En fazla 5 MiB")
            body.extend(chunk)
        if not body:
            raise HTTPException(422, "Dosya boş")
        data = bytes(body)
        digest = sha256(data).hexdigest()
        media = req.headers.get("content-type", "application/octet-stream")[:100]

        def store():
            from .incidents import write_history

            with m.db.begin() as c:
                top = top_of(c, iid)
                fid = c.execute(
                    files.insert()
                    .values(
                        incident=top,
                        name=name,
                        media_type=media,
                        size=len(data),
                        sha256=digest,
                        category=category,
                        description=description or None,
                        content=data,
                        added_by=req.state.actor,
                        added_at=now(),
                    )
                    .returning(files.c.id)
                ).scalar_one()
                write_history(
                    c,
                    top,
                    req.state.actor,
                    "evidence",
                    f"Kanıt dosyası eklendi: {name} (sha256 {digest[:16]}…)",
                )
                audit(c, req, f"evidence file {fid} sha256 {digest}", "incident")
            return dict(id=fid, sha256=digest, size=len(data))

        return await run_in_threadpool(store)

    @m.app.get("/api/incidents/{iid}/evidence/manifest")
    def manifest(iid: int, req: Request):
        with m.db.connect() as c:
            top = top_of(c, iid)
            rows = c.execute(
                sa.select(
                    files.c.id,
                    files.c.name,
                    files.c.category,
                    files.c.size,
                    files.c.sha256,
                    files.c.media_type,
                    files.c.added_by,
                    files.c.added_at,
                    files.c.removed_at,
                    files.c.description,
                )
                .where(files.c.incident == top)
                .order_by(files.c.id)
            ).all()
        items = [row_dict(x) for x in rows]
        canonical = json.dumps(
            [
                dict(
                    id=x["id"],
                    name=x["name"],
                    sha256=x["sha256"],
                    size=x["size"],
                    removed=x["removed_at"] is not None,
                )
                for x in items
            ],
            sort_keys=True,
            separators=(",", ":"),
        )
        return dict(
            incident=top,
            files=items,
            manifest_sha256=sha256(canonical.encode()).hexdigest(),
            generated_at=now(),
            generated_by=req.state.actor,
            note="Özet, dosya listesinin ve SHA-256 değerlerinin kanonik JSON'udur; "
            "dış zaman damgası veya imza içermez.",
        )

    @m.app.get("/api/evidence/{fid}")
    def download(fid: int, req: Request):
        with m.db.begin() as c:
            row = c.execute(sa.select(files).where(files.c.id == fid)).first()
            if not row or row.removed_at:
                raise HTTPException(404, "Kanıt bulunamadı")
            if sha256(row.content).hexdigest() != row.sha256:
                raise HTTPException(409, "Kanıt bütünlük denetimi başarısız")
            c.execute(
                access.insert().values(
                    file=fid, actor=req.state.actor, action="download", at=now()
                )
            )
            audit(c, req, f"evidence file {fid} download", "incident")
        return Response(
            row.content,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="evidence-{fid}.bin"',
                "X-Content-SHA256": row.sha256,
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "Cache-Control": "no-store",
            },
        )

    @m.app.get("/api/evidence/{fid}/access")
    def access_history(fid: int):
        with m.db.connect() as c:
            if not c.scalar(sa.select(files.c.id).where(files.c.id == fid)):
                raise HTTPException(404, "Kanıt bulunamadı")
            rows = c.execute(
                sa.select(access)
                .where(access.c.file == fid)
                .order_by(access.c.id.desc())
            ).all()
        return [row_dict(x, drop=("org_id",)) for x in rows]

    @m.app.delete("/api/evidence/{fid}")
    def remove(fid: int, req: Request):
        from .incidents import write_history

        with m.db.begin() as c:
            m.lock_admin(c, req)
            row = c.execute(
                sa.select(files.c.incident, files.c.name, files.c.removed_at).where(
                    files.c.id == fid
                )
            ).first()
            if not row or row.removed_at:
                raise HTTPException(404, "Kanıt bulunamadı")
            # Content is kept (soft delete) so the manifest stays verifiable;
            # retention removes it together with the incident.
            c.execute(
                files.update()
                .where(files.c.id == fid)
                .values(removed_by=req.state.actor, removed_at=now())
            )
            write_history(
                c,
                row.incident,
                req.state.actor,
                "evidence",
                f"Kanıt dosyası kaldırıldı: {row.name}",
            )
            audit(c, req, f"evidence file {fid} removed", "incident")
        return {"ok": True}

    # Audit verification history ----------------------------------------------
    @m.app.post("/api/audit/verifications")
    def verify_now(req: Request):
        from .maintenance import audit_verify
        from .tenancy import ORG

        if m.db.dialect.name != "postgresql":
            raise HTTPException(501, "Hash zinciri yalnız PostgreSQL'de")
        with m.db.begin() as c:
            out = audit_verify(c, ORG.get())
            c.execute(
                verifications.insert().values(
                    at=now(),
                    intact=out["intact"],
                    checked=out["checked"] or 0,
                    broken_at=out["broken_at"],
                    head=out["head"],
                    trigger="manual",
                    actor=req.state.actor,
                )
            )
            audit(
                c,
                req,
                "intact" if out["intact"] else f"broken at {out['broken_at']}",
                "audit",
            )
        return out

    @m.app.get("/api/audit/verifications")
    def verification_history():
        with m.db.connect() as c:
            rows = c.execute(
                sa.select(verifications).order_by(verifications.c.id.desc()).limit(100)
            ).all()
        items = [row_dict(x, drop=("org_id",)) for x in rows]
        warnings = []
        if not items:
            warnings.append("Henüz doğrulama yapılmadı")
        else:
            if not items[0]["intact"]:
                warnings.append("Son doğrulamada zincir bozuk")
            if now() - items[0]["at"] > timedelta(hours=48):
                warnings.append("Son doğrulama 48 saatten eski")
        return dict(
            items=items,
            warnings=warnings,
            limitation="Yerel hash zinciri, veritabanı sahibi yetkisine sahip birinin "
            "zinciri baştan yazmasını tek başına engellemez; dış değişmez depolama "
            "yapılandırılmadıkça kurcalamaya karşı tam koruma sağlamaz.",
        )

    # Compliance workspace ------------------------------------------------------
    def known(control):
        from .compliance import CONTROLS

        if control not in {x["id"] for x in CONTROLS}:
            raise HTTPException(404, "Kontrol bulunamadı")

    @m.app.get("/api/compliance/workspace")
    def compliance_workspace():
        with m.db.connect() as c:
            return workspace(c)

    @m.app.put("/api/compliance/controls/{control}")
    def put_record(control: str, data: RecordIn, req: Request):
        known(control)
        with m.db.begin() as c:
            m.lock_admin(c, req)
            values = dict(
                data.model_dump(), updated_by=req.state.actor, updated_at=now()
            )
            if not c.execute(
                records.update().where(records.c.control == control).values(**values)
            ).rowcount:
                c.execute(records.insert().values(control=control, **values))
            audit(c, req, f"control {control} → {data.status}", "compliance")
        return {"ok": True}

    @m.app.post("/api/compliance/controls/{control}/tasks", status_code=201)
    def add_task(control: str, data: TaskIn, req: Request):
        known(control)
        with m.db.begin() as c:
            m.lock_admin(c, req)
            tid = c.execute(
                tasks.insert()
                .values(
                    control=control,
                    title=data.title,
                    owner=data.owner or None,
                    due=data.due,
                    state="open",
                    created_by=req.state.actor,
                    created_at=now(),
                )
                .returning(tasks.c.id)
            ).scalar_one()
            audit(c, req, f"control {control} task {tid}", "compliance")
        return dict(id=tid)

    @m.app.patch("/api/compliance/tasks/{tid}")
    def patch_task(tid: int, data: TaskPatch, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if not c.execute(
                tasks.update()
                .where(tasks.c.id == tid)
                .values(
                    state=data.state, done_at=now() if data.state == "done" else None
                )
            ).rowcount:
                raise HTTPException(404, "Görev bulunamadı")
            audit(c, req, f"task {tid} → {data.state}", "compliance")
        return {"ok": True}

    @m.app.get("/api/compliance/export")
    def compliance_export(req: Request, format: Literal["csv", "md"] = "csv"):
        with m.db.connect() as c:
            ws = workspace(c)
        rows = list(export_rows(ws))
        stamp = now().strftime("%Y%m%d")
        if format == "csv":
            buf = io.StringIO()
            buf.write("# " + ws["disclaimer"] + "\n")
            w = csv.DictWriter(buf, fieldnames=list(rows[0]))
            w.writeheader()
            for x in rows:
                # Neutralize spreadsheet formulas in user-entered text.
                w.writerow(
                    {
                        k: (
                            "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v
                        )
                        for k, v in x.items()
                    }
                )
            body, media, ext = buf.getvalue(), "text/csv; charset=utf-8", "csv"
        else:
            lines = [
                f"# Kontrol çalışma alanı ({stamp})",
                "",
                f"> {ws['disclaimer']}",
                "",
                "| Kontrol | ISO 27001 | NIST CSF | CIS | Gizlilik | Platform | Kurum durumu | Sahip | Gözden geçirme | Açık görev |",
                "|---|---|---|---|---|---|---|---|---|---|",
            ]
            for x in rows:
                cells = [
                    x["title"],
                    x["iso27001"],
                    x["nist_csf"],
                    x["cis"],
                    x["privacy"],
                    x["platform_capability"],
                    x["org_status"],
                    x["owner"],
                    x["review_due"],
                    str(x["open_tasks"]),
                ]
                lines.append(
                    "| " + " | ".join(str(v).replace("|", "/") for v in cells) + " |"
                )
            body, media, ext = (
                "\n".join(lines) + "\n",
                "text/markdown; charset=utf-8",
                "md",
            )
        return Response(
            body,
            media_type=media,
            headers={
                "Content-Disposition": f'attachment; filename="compliance-{stamp}.{ext}"'
            },
        )

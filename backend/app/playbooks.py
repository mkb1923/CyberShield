"""Defensive response playbooks (V9).

A playbook is an ordered list of steps drawn from a fixed vocabulary. No step
can run commands or reach external systems:

* ``task``      – add an investigation checklist item to the incident
* ``note``      – write a timeline note
* ``notify``    – in-app notification to organization members
* ``escalate``  – raise severity one level (recorded, reversible by an analyst)
* ``response``  – request a CyberShield response action (flag_ip,
                  restrict_ip, protect_account, notify_admins, generate_report);
                  the response module's dry-run, approval and lockout
                  protections apply unchanged
* ``approval``  – pause until an Admin approves the run

Each step may carry a ``when`` condition on severity, risk, rule or asset
criticality. Runs are idempotent per (playbook, incident), can be cancelled,
and a failed run resumes from the failed step on retry. Dry runs record what
would happen without changing anything.
"""

from datetime import datetime, timezone
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from . import governance
from .catalog import SEVERITIES, TERMINAL, rank
from .schema_v8 import alerts
from .schema_v9 import cases, incident_tasks, playbook_runs as runs, playbooks

StepType = Literal["task", "note", "notify", "escalate", "response", "approval"]


class When(BaseModel):
    model_config = ConfigDict(extra="forbid")
    field: Literal["severity", "risk", "rule", "asset_criticality"]
    op: Literal["gte", "eq", "in"] = "gte"
    value: str | int | list[str]


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    type: StepType
    title: str = Field(min_length=2, max_length=200)
    action: (
        Literal[
            "notify_admins",
            "flag_ip",
            "restrict_ip",
            "protect_account",
            "generate_report",
        ]
        | None
    ) = None
    when: When | None = None


class Trigger(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rules: list[str] = Field(default_factory=list, max_length=30)
    min_severity: Literal["Düşük", "Orta", "Yüksek", "Kritik"] = "Orta"


class PlaybookIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=3, max_length=100)
    description: str = Field("", max_length=500)
    trigger: Trigger
    steps: list[Step] = Field(min_length=1, max_length=25)
    enabled: bool = True


class RunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident: int = Field(gt=0)
    dry_run: bool = True


T = dict
DEFAULTS = [
    T(
        name="Kaba kuvvet incelemesi",
        description="Parola denemeleri ve ardından gelen başarılı girişler için.",
        trigger=T(
            rules=["brute_force", "password_spraying", "credential_stuffing"],
            min_severity="Orta",
        ),
        steps=[
            T(
                type="task",
                title="Kaynak IP'nin diğer hesaplara denemelerini tehdit avında arayın",
            ),
            T(
                type="task",
                title="Hedef hesaplarda başarılı giriş olup olmadığını doğrulayın",
            ),
            T(
                type="response",
                title="Kaynak IP'yi izleme listesine al",
                action="flag_ip",
            ),
            T(
                type="approval",
                title="IP kısıtlaması için yönetici onayı",
                when=T(field="severity", op="gte", value="Yüksek"),
            ),
            T(
                type="response",
                title="Geçici IP kısıtlaması (onaylı)",
                action="restrict_ip",
                when=T(field="severity", op="gte", value="Yüksek"),
            ),
        ],
    ),
    T(
        name="Şüpheli giriş incelemesi",
        description="Yeni kaynak, olağandışı saat veya başarısızlık sonrası başarılı giriş.",
        trigger=T(
            rules=["success_after_failures", "new_source_login", "unusual_login_time"],
            min_severity="Orta",
        ),
        steps=[
            T(type="task", title="Hesap sahibiyle girişi doğrulayın"),
            T(
                type="task",
                title="Oturum sonrası etkinliği (yetki, dosya, servis) inceleyin",
            ),
            T(
                type="response",
                title="Hesap koruma önerisi",
                action="protect_account",
                when=T(field="severity", op="eq", value="Kritik"),
            ),
            T(type="notify", title="Analistleri bilgilendir"),
        ],
    ),
    T(
        name="Yetki yükseltme incelemesi",
        description="Grup üyeliği, sudoers ve yeni hesap değişiklikleri.",
        trigger=T(rules=["privilege_change"], min_severity="Orta"),
        steps=[
            T(type="task", title="Değişiklik için onaylı talep kaydını bulun"),
            T(
                type="task",
                title="Eklenen hesabın son girişlerini ve gruplarını inceleyin",
            ),
            T(
                type="escalate",
                title="Kritik varlıkta önemi yükselt",
                when=T(field="asset_criticality", op="eq", value="critical"),
            ),
        ],
    ),
    T(
        name="Şüpheli yönetim işlemi",
        description="Denetim kaydı silme, denetim ilkesini değiştirme, servis kurulumu.",
        trigger=T(rules=["admin_tampering", "service_install"], min_severity="Orta"),
        steps=[
            T(
                type="note",
                title="Yedek log kaynaklarından zaman çizelgesi oluşturulmalı",
            ),
            T(type="task", title="İşlemi yapan oturumu ve kaynağını belirleyin"),
            T(type="escalate", title="Önemi yükselt"),
            T(
                type="response",
                title="Yöneticileri bilgilendir",
                action="notify_admins",
            ),
        ],
    ),
    T(
        name="Kritik vaka yükseltme",
        description="Kritik vakalar için bildirim ve rapor.",
        trigger=T(rules=[], min_severity="Kritik"),
        steps=[
            T(
                type="response",
                title="Yöneticileri bilgilendir",
                action="notify_admins",
            ),
            T(
                type="response",
                title="İnceleme raporu oluştur",
                action="generate_report",
            ),
            T(type="task", title="Etkilenen varlıkların sahiplerine ulaşın"),
        ],
    ),
]


def seed(c):
    """Install the default playbooks for the current organization (idempotent)."""
    have = set(c.scalars(sa.select(playbooks.c.name)))
    for p in DEFAULTS:
        if p["name"] not in have:
            d = PlaybookIn.model_validate(p)
            c.execute(
                playbooks.insert().values(
                    name=d.name,
                    description=d.description,
                    trigger=d.trigger.model_dump(),
                    steps=[s.model_dump() for s in d.steps],
                    updated_by="cybershield",
                )
            )


def facts(c, inc):
    rules = list(
        c.scalars(
            sa.select(alerts.c.rule)
            .join(cases, cases.c.id == alerts.c.id)
            .where(sa.or_(cases.c.id == inc["id"], cases.c.parent == inc["id"]))
        )
    )
    from .schema_v9 import assets

    values = {str(v).lower() for _, v in (inc["groups"] or [])}
    crit = (
        [
            a
            for (a,) in c.execute(
                sa.select(assets.c.criticality).where(
                    sa.func.lower(assets.c.value).in_(values)
                )
            )
        ]
        if values
        else []
    )
    order = ["low", "medium", "high", "critical"]
    return dict(
        severity=inc["severity_override"] or inc["severity"] or "Orta",
        risk=inc["risk"] or 0,
        rules=rules,
        asset_criticality=max(crit, key=order.index) if crit else None,
    )


def holds(when, f):
    if not when:
        return True
    if when.field == "severity":
        v = f["severity"]
        return (
            rank(v) >= rank(when.value)
            if when.op == "gte"
            else v == when.value
            if when.op == "eq"
            else v in when.value
        )
    if when.field == "risk":
        return (
            f["risk"] >= int(when.value)
            if when.op == "gte"
            else f["risk"] == int(when.value)
        )
    if when.field == "rule":
        vals = when.value if isinstance(when.value, list) else [when.value]
        return bool(set(vals) & set(f["rules"]))
    if when.field == "asset_criticality":
        order = ["low", "medium", "high", "critical"]
        v = f["asset_criticality"]
        if v is None:
            return False
        return (
            order.index(v) >= order.index(when.value)
            if when.op == "gte"
            else v == when.value
        )
    return False


def suggestions(c, inc):
    f = facts(c, inc)
    out = []
    for p in c.execute(sa.select(playbooks).where(playbooks.c.enabled)).all():
        t = Trigger.model_validate(p.trigger)
        if rank(f["severity"]) >= rank(t.min_severity) and (
            not t.rules or set(t.rules) & set(f["rules"])
        ):
            out.append(dict(id=p.id, name=p.name))
    return out


def advance(m, c, run, actor):
    """Execute steps from ``run.position`` until done, paused or failed."""
    from .incidents import write_history
    from .response import ensure_running

    ensure_running(c)
    from .notify import notify_members

    pb = c.execute(sa.select(playbooks).where(playbooks.c.id == run.playbook)).first()
    if not pb or not pb.enabled:
        raise HTTPException(409, "Playbook devre dışı")
    inc = (
        c.execute(sa.select(cases).where(cases.c.id == run.incident).with_for_update())
        .mappings()
        .first()
    )
    if not inc or inc["status"] in TERMINAL:
        raise HTTPException(409, "Kapalı vakada playbook sürdürülemez")
    log = list(run.log or [])
    steps = [Step.model_validate(s) for s in pb.steps]
    pos, status = run.position, "running"
    while pos < len(steps):
        s = steps[pos]
        f = facts(c, inc)
        entry = dict(
            step=pos,
            type=s.type,
            title=s.title,
            at=datetime.now(timezone.utc).isoformat(),
        )
        if not holds(s.when, f):
            log.append(dict(entry, result="skipped", detail="koşul sağlanmadı"))
            pos += 1
            continue
        if s.type == "approval":
            if not any(
                x.get("step") == pos and x.get("result") == "approved" for x in log
            ):
                log.append(
                    dict(entry, result="waiting", detail="yönetici onayı bekleniyor")
                )
                status = "waiting_approval"
                break
            pos += 1
            continue
        if run.dry_run:
            log.append(
                dict(
                    entry,
                    result="simulated",
                    detail=f"{s.type} {s.action or ''}".strip(),
                )
            )
            pos += 1
            continue
        try:
            with c.begin_nested():
                detail = ""
                if s.type == "task":
                    key = f"pb{pb.id}:{pos}"
                    if not c.scalar(
                        sa.select(incident_tasks.c.id).where(
                            incident_tasks.c.incident == inc["id"],
                            incident_tasks.c.source == key,
                        )
                    ):
                        n = c.scalar(
                            sa.select(sa.func.count()).where(
                                incident_tasks.c.incident == inc["id"]
                            )
                        )
                        c.execute(
                            incident_tasks.insert().values(
                                incident=inc["id"],
                                title=s.title,
                                position=n,
                                source=key,
                            )
                        )
                elif s.type == "note":
                    write_history(
                        c, inc["id"], actor, "playbook", f"{pb.name}: {s.title}"
                    )
                elif s.type == "notify":
                    detail = f"{notify_members(c, inc['id'], f'{pb.name}: {s.title} (vaka #{inc["id"]})', roles=('Analyst', 'Admin'), severity=f['severity'], event='threat')} alıcı"
                elif s.type == "escalate":
                    cur = f["severity"]
                    new = SEVERITIES[min(3, SEVERITIES.index(cur) + 1)]
                    c.execute(
                        cases.update()
                        .where(cases.c.id == inc["id"])
                        .values(
                            severity_override=new,
                            escalated=cases.c.escalated + 1,
                            updated=sa.func.now(),
                        )
                    )
                    write_history(
                        c, inc["id"], actor, "escalation", f"{pb.name}: {cur} → {new}"
                    )
                    detail = f"{cur} → {new}"
                elif s.type == "response":
                    detail = respond(c, inc, s.action, pb.name, actor)
                log.append(dict(entry, result="done", detail=detail))
        except HTTPException as exc:
            log.append(dict(entry, result="failed", detail=str(exc.detail)[:300]))
            status = "failed"
            break
        pos += 1
    if pos >= len(steps) and status == "running":
        status = "completed"
    c.execute(
        runs.update()
        .where(runs.c.id == run.id)
        .values(
            status=status,
            position=pos,
            log=log,
            finished_at=datetime.now(timezone.utc)
            if status in ("completed", "cancelled")
            else None,
        )
    )
    write_history(
        c,
        inc["id"],
        actor,
        "playbook",
        f"{pb.name}: {status}{' (dry-run)' if run.dry_run else ''}",
    )
    return status


def respond(c, inc, action, name, actor):
    from .response import ACTIONS, request_action

    groups = dict((d, v) for d, v in (inc["groups"] or []))
    target = None
    kind = ACTIONS[action].get("needs")
    if kind == "ip":
        target = groups.get("src_ip")
    elif kind == "account":
        target = groups.get("account")
    if kind and not target:
        raise HTTPException(422, f"Vakada {kind} hedefi yok")
    from .schema_v8 import actions

    aid = request_action(
        c, action, target, inc["id"], inc["id"], f"Playbook: {name}", actor
    )
    status = c.scalar(sa.select(actions.c.status).where(actions.c.id == aid))
    return f"{action} #{aid} → {status}"


def register(m):
    def visible(c, pid):
        row = c.execute(sa.select(playbooks).where(playbooks.c.id == pid)).first()
        if not row:
            raise HTTPException(404, "Playbook bulunamadı")
        return row

    @m.app.get("/api/playbooks")
    def list_playbooks():
        with m.db.begin() as c:
            seed(c)
            return [
                dict(x)
                for x in c.execute(
                    sa.select(playbooks).order_by(playbooks.c.id)
                ).mappings()
            ]

    @m.app.post("/api/playbooks")
    def save_playbook(data: PlaybookIn, req: Request):
        values = dict(
            name=data.name,
            description=data.description,
            trigger=data.trigger.model_dump(),
            steps=[s.model_dump() for s in data.steps],
            enabled=data.enabled,
            updated_by=req.state.actor,
            updated_at=datetime.now(timezone.utc),
        )
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if not c.execute(
                playbooks.update().where(playbooks.c.name == data.name).values(**values)
            ).rowcount:
                c.execute(playbooks.insert().values(**values))
            pid = c.scalar(
                sa.select(playbooks.c.id).where(playbooks.c.name == data.name)
            )
            version = governance.save_version(c, pid, values, req.state.actor)
            req.state.target, req.state.category = (
                f"{data.name} v{version}",
                "playbook",
            )
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @m.app.get("/api/playbooks/runs")
    def list_runs(incident: int | None = None):
        q = (
            sa.select(runs, playbooks.c.name)
            .join(playbooks, playbooks.c.id == runs.c.playbook)
            .order_by(runs.c.id.desc())
            .limit(100)
        )
        if incident:
            q = q.where(runs.c.incident == incident)
        with m.db.connect() as c:
            return [dict(x) for x in c.execute(q).mappings()]

    @m.app.post("/api/playbooks/{pid}/run")
    def run_playbook(pid: int, data: RunIn, req: Request):
        with m.db.begin() as c:
            from .response import ensure_running

            ensure_running(c)
            pb = visible(c, pid)
            if not pb.enabled:
                raise HTTPException(409, "Playbook devre dışı")
            inc = (
                c.execute(sa.select(cases).where(cases.c.id == data.incident))
                .mappings()
                .first()
            )
            if not inc:
                raise HTTPException(404, "Vaka bulunamadı")
            if inc["status"] in TERMINAL:
                raise HTTPException(409, "Kapalı vakada playbook çalıştırılamaz")
            existing = c.execute(
                sa.select(runs)
                .where(runs.c.playbook == pid, runs.c.incident == data.incident)
                .with_for_update()
            ).first()
            if (
                existing
                and not (existing.dry_run and not data.dry_run)
                and existing.status != "cancelled"
            ):
                return dict(id=existing.id, status=existing.status, duplicate=True)
            if existing:
                c.execute(
                    runs.update()
                    .where(runs.c.id == existing.id)
                    .values(
                        status="running",
                        dry_run=data.dry_run,
                        position=0,
                        log=[],
                        started_by=req.state.actor,
                        started_at=datetime.now(timezone.utc),
                        finished_at=None,
                    )
                )
                rid = existing.id
            else:
                rid = c.execute(
                    runs.insert()
                    .values(
                        playbook=pid,
                        incident=data.incident,
                        status="running",
                        dry_run=data.dry_run,
                        log=[],
                        started_by=req.state.actor,
                    )
                    .returning(runs.c.id)
                ).scalar()
            status = advance(
                m,
                c,
                c.execute(sa.select(runs).where(runs.c.id == rid)).first(),
                req.state.actor,
            )
            req.state.target = f"{pb.name} → #{data.incident} {status}{' dry-run' if data.dry_run else ''}"
            req.state.category = "playbook"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(id=rid, status=status)

    def control(rid, req, verb):
        expired = False
        with m.db.begin() as c:
            m.lock_admin(c, req)
            run = c.execute(
                sa.select(runs).where(runs.c.id == rid).with_for_update()
            ).first()
            if not run:
                raise HTTPException(404, "Çalıştırma bulunamadı")
            if verb != "cancel":
                from .response import ensure_running

                ensure_running(c)
            if verb == "cancel":
                if run.status in ("completed", "cancelled"):
                    raise HTTPException(409, "Çalıştırma zaten bitti")
                c.execute(
                    runs.update()
                    .where(runs.c.id == rid)
                    .values(
                        status="cancelled",
                        finished_at=datetime.now(timezone.utc),
                        log=list(run.log or [])
                        + [dict(result="cancelled", by=req.state.actor)],
                    )
                )
                status = "cancelled"
            elif verb == "approve":
                if run.status != "waiting_approval":
                    raise HTTPException(409, "Onay beklenmiyor")
                if not governance.check_approval(c, run, req.state.actor):
                    # The wait expired: the run fails with that reason and a
                    # retry starts a new approval wait.
                    expired = True
                    status = "failed"
                    c.execute(
                        runs.update()
                        .where(runs.c.id == rid)
                        .values(
                            status=status,
                            log=list(run.log or [])
                            + [
                                dict(
                                    step=run.position,
                                    result="expired",
                                    detail="onay süresi doldu",
                                    at=datetime.now(timezone.utc).isoformat(),
                                )
                            ],
                        )
                    )
                else:
                    c.execute(
                        runs.update()
                        .where(runs.c.id == rid)
                        .values(
                            log=list(run.log or [])
                            + [
                                dict(
                                    step=run.position,
                                    result="approved",
                                    by=req.state.actor,
                                )
                            ]
                        )
                    )
                    status = advance(
                        m,
                        c,
                        c.execute(sa.select(runs).where(runs.c.id == rid)).first(),
                        req.state.actor,
                    )
            else:
                if run.status != "failed":
                    raise HTTPException(
                        409, "Yalnız başarısız çalıştırmalar yeniden denenebilir"
                    )
                log = list(run.log or [])
                if sum(item.get("result") == "retry" for item in log) >= 3:
                    raise HTTPException(409, "Yeniden deneme sınırına ulaşıldı")
                log.append(
                    dict(
                        result="retry",
                        by=req.state.actor,
                        at=datetime.now(timezone.utc).isoformat(),
                    )
                )
                c.execute(runs.update().where(runs.c.id == rid).values(log=log))
                run = c.execute(sa.select(runs).where(runs.c.id == rid)).one()
                status = advance(m, c, run, req.state.actor)
            req.state.target, req.state.category = (
                f"run {rid} {verb} → {'expired' if expired else status}",
                "playbook",
            )
            m.record(c, req, 409 if expired else 200)
        req.state.logged = True
        if expired:
            raise HTTPException(
                409, "Onay süresi doldu; çalıştırma yeniden denenebilir"
            )
        return dict(id=rid, status=status)

    @m.app.post("/api/playbooks/runs/{rid}/approve")
    def approve(rid: int, req: Request):
        return control(rid, req, "approve")

    @m.app.post("/api/playbooks/runs/{rid}/cancel")
    def cancel(rid: int, req: Request):
        return control(rid, req, "cancel")

    @m.app.post("/api/playbooks/runs/{rid}/retry")
    def retry(rid: int, req: Request):
        return control(rid, req, "retry")

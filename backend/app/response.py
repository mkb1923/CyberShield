"""Automated defensive response with safeguards.

* Global dry-run mode (default on): every action is recorded as
  ``simulated`` and nothing changes.
* Disruptive actions (``restrict_ip``, ``protect_account``) never run
  automatically; they wait in ``pending_approval`` for an Admin.
* Lockout protection refuses restrictions for protected networks, the
  detection allowlist and any address that signed in to CyberShield in the
  last 7 days.
* CyberShield never touches external infrastructure. An executed IP
  restriction is an entry in an exportable block list
  (``GET /api/response/blocklist``) that operators may feed to a firewall.
* Flags and restrictions can be rolled back.
"""

from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .catalog import SEVERITIES, rank
from .tenancy import members as m_members
from .schema_v1 import users
from .schema_v9 import audit
from .tenancy import ORG
from .schema_v3 import e
from .schema_v4 import links
from .schema_v5 import notices
from .schema_v8 import (
    actions,
    alerts,
    cases,
    history,
    iocs,
    policies,
    restrictions,
    settings,
)

ACTIONS = {
    "notify_admins": dict(
        title="Yöneticileri bilgilendir", disruptive=False, needs=None
    ),
    "flag_ip": dict(
        title="Şüpheli IP'yi izleme listesine al", disruptive=False, needs="ip"
    ),
    "restrict_ip": dict(
        title="Geçici IP kısıtlaması (24 saat)", disruptive=True, needs="ip"
    ),
    "protect_account": dict(
        title="Hesap koruma önlemleri", disruptive=True, needs="account"
    ),
    "generate_report": dict(
        title="İnceleme raporu oluştur", disruptive=False, needs=None
    ),
}
Action = Literal[
    "notify_admins", "flag_ip", "restrict_ip", "protect_account", "generate_report"
]


def now():
    return datetime.now(timezone.utc)


def config(c):
    row = c.execute(
        sa.select(settings.c.dry_run, settings.c.protected_networks)
    ).first()
    if not row:
        return True, []
    return (True if row.dry_run is None else bool(row.dry_run)), list(
        row.protected_networks or []
    )


def target_for(c, a, needs):
    if needs is None:
        return None
    dim = "src_ip" if needs == "ip" else "account"
    if a.dimension == dim:
        return str(a.group_key)
    col = e.c.src_ip if needs == "ip" else e.c.account
    value = c.scalar(
        sa.select(col)
        .join(links, links.c.raw_id == e.c.raw_id)
        .where(links.c.alert_id == a.id, col.is_not(None))
        .limit(1)
    )
    return str(value) if value else None


def incident_of(c, aid):
    if aid is None:
        return None
    return c.scalar(sa.select(cases.c.parent).where(cases.c.id == aid)) or aid


def protection(c, ip):
    """Return why ``ip`` must not be restricted, or None."""
    from .detection import Rules, allowed, current

    try:
        addr = ip_address(ip)
    except ValueError:
        return "Geçersiz IP adresi"
    _, nets = config(c)
    for n in nets:
        try:
            net = ip_network(n, strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            return f"Korunan ağ: {n}"
    if allowed(Rules(**current(c).config))(ip):
        return "Tespit izin listesinde"
    since = now() - timedelta(days=7)
    if c.scalar(
        sa.select(audit.c.id)
        .where(
            audit.c.action == "POST /api/login",
            audit.c.status == 200,
            audit.c.ip == str(addr),
            audit.c.at >= since,
            audit.c.org_id == ORG.get(),
        )
        .limit(1)
    ):
        return "Bu adresten son 7 günde CyberShield'a başarılı giriş yapıldı (kilitlenme koruması)"
    return None


def timeline(c, incident, actor, text):
    if incident:
        c.execute(
            history.insert().values(
                incident=incident, actor=actor, detail=text, kind="response"
            )
        )


class StopChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    active: bool
    reason: str = Field(min_length=3, max_length=250)


def stop_state(c, lock=False):
    from .governance import _gov

    stmt = sa.select(_gov.c.governance)
    if lock:
        stmt = stmt.with_for_update(read=True)
    stored = c.execute(stmt).scalar_one() or {}
    return stored.get("stop", dict(active=False))


def ensure_running(c):
    if stop_state(c, True)["active"]:
        raise HTTPException(409, "Acil durdurma etkin")


def execute(c, row, actor):
    """Run an action. Returns (status, result)."""
    ensure_running(c)
    act = row.action
    if act == "notify_admins":
        admins = list(
            c.scalars(
                sa.select(users.c.id).where(users.c.active, m_members(roles=("Admin",)))
            )
        )
        if row.incident:
            c.execute(
                notices.insert(),
                [
                    dict(
                        incident=row.incident,
                        recipient=u,
                        message=f"Öncelikli yanıt · {row.reason or ''}"[:200],
                    )
                    for u in admins
                ],
            )
        return "executed", dict(recipients=len(admins))
    if act == "flag_ip":
        existing = c.execute(
            sa.select(iocs).where(
                iocs.c.kind == "ip",
                iocs.c.value == row.target,
                iocs.c.source == "cybershield-response",
            )
        ).first()
        expires = now() + timedelta(days=7)
        if existing:
            c.execute(
                iocs.update()
                .where(iocs.c.id == existing.id)
                .values(active=True, expires=expires)
            )
            iid = existing.id
        else:
            iid = c.execute(
                iocs.insert().values(
                    kind="ip",
                    value=row.target,
                    provenance="heuristic",
                    source="cybershield-response",
                    confidence=60,
                    severity="Orta",
                    description=(row.reason or "Otomatik yanıt")[:500],
                    active=True,
                    created_by=actor,
                    expires=expires,
                )
            ).inserted_primary_key[0]
        return "executed", dict(ioc=iid, expires=expires.isoformat())
    if act == "restrict_ip":
        why = protection(c, row.target)
        if why:
            return "blocked", dict(safeguard=why)
        expires = now() + timedelta(hours=24)
        rid = c.execute(
            restrictions.insert().values(
                value=row.target,
                reason=(row.reason or "")[:500],
                action=row.id,
                created_by=actor,
                expires=expires,
            )
        ).inserted_primary_key[0]
        return "executed", dict(
            restriction=rid,
            expires=expires.isoformat(),
            note="Yalnız dışa aktarılan blok listesine eklendi; dış sistemlerde değişiklik yapılmadı.",
        )
    if act == "protect_account":
        return "executed", dict(
            note="Hesap koruma önerisi onaylandı ve kaydedildi. CyberShield dış hesapları değiştirmez; parola sıfırlama, MFA ve oturum sonlandırmayı ilgili sistemde uygulayın.",
            account=row.target,
        )
    if act == "generate_report":
        return "executed", dict(
            report=f"/api/incidents/{row.incident}/report?format=pdf"
            if row.incident
            else None
        )
    return "failed", dict(error="Bilinmeyen eylem")


def request_action(c, action, target, incident, alert, reason, actor, policy=None):
    ensure_running(c)
    meta = ACTIONS[action]
    dry, _ = config(c)
    values = dict(
        policy=policy,
        alert=alert,
        incident=incident,
        action=action,
        target=target,
        dry_run=dry,
        reason=(reason or "")[:500],
        requested_by=actor,
    )
    if dry:
        values.update(
            status="simulated",
            result=dict(note="Dry-run modu: hiçbir değişiklik yapılmadı."),
        )
    elif meta["disruptive"]:
        values.update(status="pending_approval")
    else:
        values.update(status="running")
    aid = c.execute(actions.insert().values(**values)).inserted_primary_key[0]
    row = c.execute(sa.select(actions).where(actions.c.id == aid)).one()
    if values["status"] == "running":
        status, result = execute(c, row, actor)
        c.execute(
            actions.update()
            .where(actions.c.id == aid)
            .values(status=status, result=result, decided_at=now(), decided_by=actor)
        )
        values["status"] = status
    label = {
        "simulated": "simüle edildi (dry-run)",
        "pending_approval": "onay bekliyor",
        "executed": "uygulandı",
        "blocked": "güvenlik korumasıyla durduruldu",
    }.get(values["status"], values["status"])
    timeline(
        c,
        incident,
        actor,
        f"Yanıt #{aid} · {meta['title']}{' · ' + target if target else ''} · {label}",
    )
    return aid


def evaluate(c, aid):
    """Apply enabled response policies to a new or updated alert."""
    a = c.execute(sa.select(alerts).where(alerts.c.id == aid)).one()
    if a.rule == "manual_report" or stop_state(c, True)["active"]:
        return []
    made = []
    for p in c.execute(
        sa.select(policies).where(policies.c.enabled).order_by(policies.c.id)
    ).all():
        if (
            rank(a.severity) < rank(p.min_severity)
            or (a.confidence or 0) < p.min_confidence
        ):
            continue
        if p.rules and a.rule not in p.rules:
            continue
        if c.scalar(
            sa.select(actions.c.id).where(
                actions.c.policy == p.id,
                actions.c.alert == aid,
                actions.c.action == p.action,
            )
        ):
            continue
        meta = ACTIONS.get(p.action)
        if not meta:
            continue
        tgt = target_for(c, a, meta["needs"])
        if meta["needs"] and not tgt:
            continue
        made.append(
            request_action(
                c,
                p.action,
                tgt,
                incident_of(c, aid),
                aid,
                f"Politika: {p.name} · alarm #{aid} {a.rule} ({a.severity}, güven %{a.confidence or 0})",
                "cybershield",
                policy=p.id,
            )
        )
    return made


class Manual(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    action: Action
    target: str | None = Field(None, max_length=255)
    incident: int | None = Field(None, gt=0)
    reason: str = Field(min_length=3, max_length=500)

    @field_validator("target")
    @classmethod
    def clean(cls, v):
        return v or None


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field("", max_length=500)


class PolicyEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    min_severity: Literal["Düşük", "Orta", "Yüksek", "Kritik"]
    min_confidence: int = Field(ge=0, le=100)
    rules: list[str] = Field(default_factory=list, max_length=50)


class ResponseSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dry_run: bool
    protected_networks: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("protected_networks")
    @classmethod
    def nets(cls, v):
        try:
            return [str(ip_network(x, strict=False)) for x in v]
        except ValueError:
            raise ValueError("Geçersiz ağ") from None


def plain(row):
    d = dict(row._mapping)
    for k, v in d.items():
        if isinstance(v, datetime) and v.tzinfo is None:
            d[k] = v.replace(tzinfo=timezone.utc)
    return d


def register(m):
    app = m.app

    @app.get("/api/response/actions")
    def list_actions(
        status: str | None = Query(None, max_length=30),
        incident: int | None = None,
        page: int = Query(1, ge=1, le=10000),
        size: int = Query(25, ge=1, le=100),
    ):
        q = sa.select(actions)
        if status:
            q = q.where(actions.c.status == status)
        if incident:
            q = q.where(actions.c.incident == incident)
        with m.db.connect() as c:
            total = c.scalar(sa.select(sa.func.count()).select_from(q.subquery()))
            rows = c.execute(
                q.order_by(actions.c.id.desc()).limit(size).offset((page - 1) * size)
            ).all()
            pending = c.scalar(
                sa.select(sa.func.count()).where(actions.c.status == "pending_approval")
            )
            dry, _ = config(c)
        return dict(
            items=[
                dict(plain(r), title=ACTIONS.get(r.action, {}).get("title", r.action))
                for r in rows
            ],
            total=total,
            page=page,
            size=size,
            pending=pending,
            dry_run=dry,
        )

    @app.post("/api/response/actions")
    def manual(data: Manual, req: Request):
        meta = ACTIONS[data.action]
        if meta["needs"] == "ip":
            try:
                data.target = str(ip_address(data.target or ""))
            except ValueError:
                raise HTTPException(422, "Geçerli bir IP adresi girin")
        elif meta["needs"] and not data.target:
            raise HTTPException(422, "Hedef gerekli")
        with m.db.begin() as c:
            if data.incident and not c.scalar(
                sa.select(cases.c.id).where(cases.c.id == data.incident)
            ):
                raise HTTPException(404, "Vaka bulunamadı")
            aid = request_action(
                c,
                data.action,
                data.target,
                incident_of(c, data.incident),
                None,
                data.reason,
                req.state.actor,
            )
            req.state.target = f"#{aid} {data.action} {data.target or ''}"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(id=aid)

    def decide(aid, req, verdict, reason=""):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            row = c.execute(
                sa.select(actions).where(actions.c.id == aid).with_for_update()
            ).first()
            if not row:
                raise HTTPException(404, "Eylem bulunamadı")
            if row.status != "pending_approval":
                raise HTTPException(409, "Eylem onay beklemiyor")
            actor = req.state.actor
            if verdict == "approve":
                from .governance import check_response_approval

                ensure_running(c)
                check_response_approval(c, row, actor)
            if verdict == "reject":
                status, result = "rejected", dict(reason=reason)
            else:
                dry, _ = config(c)
                if dry:
                    status, result = (
                        "simulated",
                        dict(
                            note="Onay sırasında dry-run modu açıktı; değişiklik yapılmadı."
                        ),
                    )
                else:
                    status, result = execute(c, row, actor)
            c.execute(
                actions.update()
                .where(actions.c.id == aid)
                .values(
                    status=status, result=result, decided_by=actor, decided_at=now()
                )
            )
            timeline(
                c,
                row.incident,
                actor,
                f"Yanıt #{aid} · {ACTIONS[row.action]['title']} · {status}",
            )
            req.state.target = f"#{aid} {row.action} {row.target or ''} → {status}"
            m.record(c, req, 409 if status == "blocked" else 200)
        req.state.logged = True
        if status == "blocked":
            raise HTTPException(409, result["safeguard"])
        return dict(id=aid, status=status, result=result)

    @app.post("/api/response/actions/{aid}/approve")
    def approve(aid: int, req: Request):
        return decide(aid, req, "approve")

    @app.post("/api/response/actions/{aid}/reject")
    def reject(aid: int, data: Decision, req: Request):
        return decide(aid, req, "reject", data.reason)

    @app.post("/api/response/actions/{aid}/rollback")
    def rollback(aid: int, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            row = c.execute(
                sa.select(actions).where(actions.c.id == aid).with_for_update()
            ).first()
            if not row:
                raise HTTPException(404, "Eylem bulunamadı")
            if row.status != "executed" or row.action not in ("flag_ip", "restrict_ip"):
                raise HTTPException(409, "Bu eylem geri alınamaz")
            if row.action == "flag_ip":
                c.execute(
                    iocs.update()
                    .where(iocs.c.id == row.result["ioc"])
                    .values(active=False)
                )
            else:
                c.execute(
                    restrictions.update()
                    .where(restrictions.c.id == row.result["restriction"])
                    .values(revoked_at=now(), revoked_by=req.state.actor)
                )
            c.execute(
                actions.update()
                .where(actions.c.id == aid)
                .values(
                    status="rolled_back",
                    result=dict(row.result, rolled_back_by=req.state.actor),
                )
            )
            timeline(c, row.incident, req.state.actor, f"Yanıt #{aid} geri alındı")
            req.state.target = f"#{aid}"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @app.get("/api/response/policies")
    def list_policies():
        with m.db.connect() as c:
            return [
                dict(
                    plain(p),
                    title=ACTIONS.get(p.action, {}).get("title"),
                    disruptive=ACTIONS.get(p.action, {}).get("disruptive"),
                )
                for p in c.execute(sa.select(policies).order_by(policies.c.id))
            ]

    @app.put("/api/response/policies/{pid}")
    def edit_policy(pid: int, data: PolicyEdit, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            done = c.execute(
                policies.update()
                .where(policies.c.id == pid)
                .values(
                    **data.model_dump(), updated_by=req.state.actor, updated_at=now()
                )
            ).rowcount
            if not done:
                raise HTTPException(404, "Politika bulunamadı")
            req.state.target = f"#{pid} enabled={data.enabled} {data.min_severity}/{data.min_confidence}"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @app.put("/api/response/stop")
    def set_stop(data: StopChange, req: Request):
        from .governance import _gov, governance

        with m.db.begin() as c:
            m.lock_admin(c, req)
            old = stop_state(c)
            if old["active"] == data.active:
                raise HTTPException(409, "Durum zaten ayarlandı")
            if (
                not data.active
                and (governance(c).separation_of_duties or old.get("two_person"))
                and old.get("actor_id") == req.state.user["id"]
            ):
                raise HTTPException(403, "Başka bir yönetici gerekli")
            state = dict(
                active=data.active,
                actor_id=req.state.user["id"],
                two_person=governance(c).separation_of_duties,
                actor=req.state.actor,
                at=now().isoformat(),
                reason=data.reason,
            )
            prev = c.scalar(sa.select(_gov.c.governance)) or {}
            c.execute(_gov.update().values(governance={**prev, "stop": state}))
            c.execute(settings.update().values(dry_run=True))
            req.state.category = "response"
            req.state.target = f"emergency_stop={data.active}"
            req.state.changes = dict(before=old, after=state)
            m.record(c, req, 200)
        req.state.logged = True
        return state

    @app.get("/api/response/settings")
    def read_settings():
        with m.db.connect() as c:
            dry, nets = config(c)
            stop = stop_state(c)
        return dict(
            stop=stop,
            dry_run=dry,
            protected_networks=nets,
            actions=ACTIONS,
            severities=SEVERITIES,
        )

    @app.put("/api/response/settings")
    def write_settings(data: ResponseSettings, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if not data.dry_run:
                ensure_running(c)
            c.execute(
                settings.update().values(
                    dry_run=data.dry_run, protected_networks=data.protected_networks
                )
            )
            req.state.target = (
                f"dry_run={data.dry_run} protected={len(data.protected_networks)}"
            )
            m.record(c, req, 200)
        req.state.logged = True
        return data

    @app.get("/api/response/blocklist")
    def blocklist():
        with m.db.connect() as c:
            rows = c.scalars(
                sa.select(restrictions.c.value)
                .where(
                    restrictions.c.revoked_at.is_(None), restrictions.c.expires > now()
                )
                .distinct()
                .order_by(restrictions.c.value)
            ).all()
        body = "# CyberShield onaylı geçici IP kısıtlamaları\n" + "".join(
            v + "\n" for v in rows
        )
        return Response(body, media_type="text/plain; charset=utf-8")

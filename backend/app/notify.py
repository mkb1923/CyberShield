"""Notification preferences, channels and delivery (V9).

* In-app notifications respect each member's preferences.
* External channels (webhook, e-mail) are **disabled by default**: a channel
  must be enabled by an Admin *and* the deployment must set
  ``CS_EXTERNAL_NOTIFICATIONS=1``; otherwise deliveries are recorded as
  ``skipped``. Tests inject a mock transport.
* Webhook targets must be https URLs without credentials whose host resolves
  only to public addresses (SSRF protection); this is checked when the channel
  is saved and again immediately before each delivery.
* Deliveries are de-duplicated per channel by a key such as ``sla:42``.
"""

import ipaddress
import json
import os
import re
import socket
import urllib.request
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

import sqlalchemy as sa
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from .catalog import rank
from .schema_v5 import notices
from .schema_v9 import (
    deliveries,
    notification_channels as channels,
    notification_prefs as prefs,
)
from .tenancy import members

Severity = Literal["Düşük", "Orta", "Yüksek", "Kritik"]
MAX_ATTEMPTS = 3


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class PrefsIn(Strict):
    min_severity: Severity = "Yüksek"
    assignments: bool = True
    sla: bool = True


class ChannelIn(Strict):
    kind: Literal["webhook", "email"]
    name: str = Field(min_length=2, max_length=100)
    target: str = Field(min_length=3, max_length=500)
    min_severity: Severity = "Kritik"
    enabled: bool = False


def resolve(host):
    return {ai[4][0] for ai in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}


def check_webhook(url, resolver=None):
    """Raise ValueError unless ``url`` is a safe public https endpoint."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise ValueError("Yalnız https adresleri")
    if parts.username or parts.password:
        raise ValueError("Adreste kimlik bilgisi olamaz")
    if parts.port not in (None, 443):
        raise ValueError("Yalnız 443 portu")
    host = parts.hostname or ""
    if (
        not host
        or host == "localhost"
        or host.endswith((".local", ".internal", ".localhost"))
    ):
        raise ValueError("Yerel ağ adresleri engellendi")
    try:
        addrs = {host} if ipaddress.ip_address(host) else set()
    except ValueError:
        try:
            addrs = (resolver or resolve)(host)
        except OSError:
            raise ValueError("Ana bilgisayar çözümlenemedi")
    for a in addrs:
        ip = ipaddress.ip_address(a)
        if not ip.is_global or ip.is_multicast:
            raise ValueError("Özel, yerel veya ayrılmış adreslere gönderim engellendi")
    return url


def check_email(addr):
    if not re.fullmatch(r"[^@\s,;<>]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}", addr):
        raise ValueError("Geçersiz e-posta adresi")
    return addr


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http_transport(channel, subject, payload):
    """Default transport. Only used when external notifications are enabled."""
    if channel.kind == "webhook":
        check_webhook(channel.target)
        req = urllib.request.Request(
            channel.target,
            data=json.dumps(payload, ensure_ascii=False, default=str).encode(),
            headers={
                "Content-Type": "application/json",
                "User-Agent": "CyberShield-Notifier",
            },
            method="POST",
        )
        with urllib.request.build_opener(NoRedirect).open(req, timeout=5) as res:
            if res.status >= 300:
                raise OSError(f"HTTP {res.status}")
        return
    import smtplib
    from email.message import EmailMessage

    host = os.getenv("CS_SMTP_HOST")
    if not host:
        raise OSError("CS_SMTP_HOST tanımlı değil")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = (
        subject,
        os.getenv("CS_SMTP_FROM", "cybershield@localhost"),
        channel.target,
    )
    msg.set_content(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    with smtplib.SMTP(host, int(os.getenv("CS_SMTP_PORT", "587")), timeout=10) as s:
        s.starttls()
        if os.getenv("CS_SMTP_USER"):
            s.login(os.environ["CS_SMTP_USER"], os.environ.get("CS_SMTP_PASSWORD", ""))
        s.send_message(msg)


transport = http_transport


def external_enabled():
    return os.getenv("CS_EXTERNAL_NOTIFICATIONS") == "1"


def queue(c, subject, severity, dedupe):
    """Record deliveries for enabled channels that accept ``severity``."""
    for ch in c.execute(sa.select(channels).where(channels.c.enabled)).all():
        if rank(severity) < rank(ch.min_severity):
            continue
        exists = c.scalar(
            sa.select(deliveries.c.id).where(
                deliveries.c.channel == ch.id, deliveries.c.dedupe == dedupe[:120]
            )
        )
        if exists:
            continue
        c.execute(
            deliveries.insert().values(
                channel=ch.id,
                dedupe=dedupe[:120],
                subject=subject[:300],
                status="pending",
            )
        )


def flush(c, send=None):
    """Attempt pending deliveries for the current organization."""
    send = send or transport
    done = 0
    for d in c.execute(
        sa.select(deliveries, channels.c.kind, channels.c.target, channels.c.enabled)
        .join(channels, channels.c.id == deliveries.c.channel)
        .where(deliveries.c.status.in_(("pending", "retry")))
        .limit(50)
        .with_for_update(of=deliveries, skip_locked=True)
    ).all():
        if not d.enabled or not external_enabled():
            c.execute(
                deliveries.update()
                .where(deliveries.c.id == d.id)
                .values(status="skipped", error="Dış bildirimler kapalı")
            )
            continue
        try:
            send(
                d,
                d.subject,
                dict(subject=d.subject, key=d.dedupe, at=datetime.now(timezone.utc)),
            )
            status, error = "sent", None
        except Exception as exc:  # delivery failures must never break the worker
            status = "failed" if d.attempts + 1 >= MAX_ATTEMPTS else "retry"
            error = f"{type(exc).__name__}: {exc}"[:300]
        c.execute(
            deliveries.update()
            .where(deliveries.c.id == d.id)
            .values(
                status=status, error=error, attempts=d.attempts + 1, at=sa.func.now()
            )
        )
        done += 1
    return done


def notify_members(c, incident, message, roles=None, severity="Orta", event="threat"):
    """In-app notification for members whose preferences accept this event."""
    from .schema_v1 import users

    ids = list(
        c.scalars(sa.select(users.c.id).where(users.c.active, members(roles=roles)))
    )
    if not ids:
        return 0
    chosen = {
        p.user_id: p
        for p in c.execute(sa.select(prefs).where(prefs.c.user_id.in_(ids))).all()
    }
    sent = []
    for uid in ids:
        p = chosen.get(uid)
        if p and event == "assignment" and not p.assignments:
            continue
        if p and event == "sla" and not p.sla:
            continue
        if (
            p
            and event in ("threat", "escalation")
            and rank(severity) < rank(p.min_severity)
        ):
            continue
        sent.append(dict(incident=incident, recipient=uid, message=message[:300]))
    if sent:
        c.execute(notices.insert(), sent)
    queue(c, message, severity, f"{event}:{incident}")
    return len(sent)


def sla_sweep(c):
    """Notify once per incident when it passes its SLA deadline."""
    from .investigation import sla, sla_hours
    from .schema_v8 import history
    from .schema_v9 import cases

    hours = sla_hours(c)
    count = 0
    from .catalog import TERMINAL

    for row in c.execute(
        sa.select(cases).where(
            cases.c.parent.is_(None), cases.c.status.not_in(TERMINAL)
        )
    ).mappings():
        state = sla(row, hours)
        if not state["overdue"] or c.scalar(
            sa.select(history.c.id)
            .where(history.c.incident == row["id"], history.c.kind == "sla_breach")
            .limit(1)
        ):
            continue
        from .incidents import write_history

        write_history(
            c,
            row["id"],
            "cybershield",
            "sla_breach",
            f"SLA aşıldı (son tarih {state['due']:%Y-%m-%d %H:%M} UTC)",
        )
        notify_members(
            c,
            row["id"],
            f"Vaka #{row['id']} SLA süresini aştı",
            severity=row["severity_override"] or row["severity"] or "Orta",
            event="sla",
        )
        count += 1
    return count


def register(m):
    @m.app.get("/api/notifications/prefs")
    def get_prefs(req: Request):
        with m.db.connect() as c:
            row = (
                c.execute(
                    sa.select(prefs).where(prefs.c.user_id == req.state.user["id"])
                )
                .mappings()
                .first()
            )
        return dict(row) if row else PrefsIn().model_dump()

    @m.app.put("/api/notifications/prefs")
    def put_prefs(data: PrefsIn, req: Request):
        uid = req.state.user["id"]
        with m.db.begin() as c:
            if not c.execute(
                prefs.update().where(prefs.c.user_id == uid).values(**data.model_dump())
            ).rowcount:
                c.execute(prefs.insert().values(user_id=uid, **data.model_dump()))
        return data.model_dump()

    @m.app.get("/api/notifications/channels")
    def list_channels():
        with m.db.connect() as c:
            items = [
                dict(x)
                for x in c.execute(
                    sa.select(channels).order_by(channels.c.id)
                ).mappings()
            ]
            recent = [
                dict(x)
                for x in c.execute(
                    sa.select(deliveries).order_by(deliveries.c.id.desc()).limit(50)
                ).mappings()
            ]
        return dict(items=items, deliveries=recent, external_enabled=external_enabled())

    @m.app.post("/api/notifications/channels")
    def add_channel(data: ChannelIn, req: Request):
        try:
            target = (
                check_webhook(data.target)
                if data.kind == "webhook"
                else check_email(data.target)
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        with m.db.begin() as c:
            m.lock_admin(c, req)
            cid = c.execute(
                channels.insert()
                .values(
                    kind=data.kind,
                    name=data.name,
                    target=target,
                    min_severity=data.min_severity,
                    enabled=data.enabled,
                    created_by=req.state.actor,
                )
                .returning(channels.c.id)
            ).scalar()
            req.state.target = f"{data.kind} {data.name} enabled={data.enabled}"
            req.state.category = "notification"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(id=cid)

    @m.app.post("/api/notifications/channels/{cid}/toggle")
    def toggle_channel(cid: int, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if not c.execute(
                channels.update()
                .where(channels.c.id == cid)
                .values(enabled=sa.not_(channels.c.enabled))
            ).rowcount:
                raise HTTPException(404, "Kanal bulunamadı")
            req.state.target = f"kanal {cid}"
            req.state.category = "notification"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @m.app.post("/api/notifications/retry")
    def retry_failed(req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            n = c.execute(
                deliveries.update()
                .where(deliveries.c.status == "failed")
                .values(status="retry", attempts=0)
            ).rowcount
        return dict(requeued=n)

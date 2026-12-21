"""Threat intelligence: indicators of compromise, asset registry, MITRE
ATT&CK catalogue and per-IP context.

Provenance is explicit everywhere:
* ``verified``  – entered by an analyst or imported from a configured feed
  (``INTEL_FILE`` or the existing ``IP_FEED``). Only verified indicators raise
  ``ioc_match`` alerts.
* ``heuristic`` – produced by CyberShield itself (for example the
  ``flag_ip`` response). Heuristic indicators add a small, labelled risk
  factor but never raise alerts on their own.
No external service is contacted; feeds are local files supplied by the
operator.
"""

import json
import re
from urllib.parse import urlsplit
import os
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .catalog import RULES, describe
from .schema_v3 import e
from .schema_v8 import alerts, cases, iocs
from .util import plain

HASHES = {"md5": 32, "sha1": 40, "sha256": 64}
Kind = Literal[
    "md5", "sha1", "sha256", "ip", "network", "domain", "url", "user_agent", "account"
]


extra_settings = sa.table(
    "settings", sa.column("hash_exempt", sa.JSON), sa.column("attack_catalog", sa.JSON)
)


class HashExempt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    values: list[str] = Field(max_length=500)

    @model_validator(mode="after")
    def checked(self):
        if any(
            not re.fullmatch(r"(?:[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})", v)
            for v in self.values
        ):
            raise ValueError("Invalid digest")
        self.values = sorted({v.lower() for v in self.values})
        return self


class IocIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Kind
    value: str = Field(min_length=1, max_length=512)
    confidence: int = Field(80, ge=0, le=100)
    severity: Literal["Düşük", "Orta", "Yüksek", "Kritik"] = "Yüksek"
    description: str = Field("", max_length=500)
    source: str = Field("analyst", min_length=1, max_length=100)
    days: int | None = Field(90, ge=1, le=3650)

    @model_validator(mode="after")
    def normalise(self):
        if self.kind in HASHES:
            if not re.fullmatch(
                "[A-Fa-f0-9]{" + str(HASHES[self.kind]) + "}", self.value
            ):
                raise ValueError("Invalid digest")
            self.value = self.value.lower()
        elif self.kind == "ip":
            self.value = str(ip_address(self.value))
        elif self.kind == "network":
            self.value = str(ip_network(self.value, strict=False))
        elif self.kind == "domain":
            domain = self.value.removesuffix(".").encode("idna").decode("ascii").lower()
            if (
                len(domain) > 253
                or "." not in domain
                or not all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in domain.split(".")
                )
            ):
                raise ValueError("Geçersiz alan adı")
            self.value = domain
        elif self.kind == "url":
            url = urlsplit(self.value)
            if (
                url.scheme not in {"http", "https"}
                or not url.hostname
                or url.username is not None
                or url.port == 0
                or any(x.isspace() or ord(x) < 32 or x == chr(92) for x in self.value)
            ):
                raise ValueError("Geçersiz HTTP(S) adresi")
            self.value = self.value.lower()
        else:
            self.value = self.value.lower()
        if self.source.startswith("cybershield"):
            raise ValueError("Ayrılmış kaynak adı")
        return self


class AssetIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Literal["host", "account", "ip", "network"]
    value: str = Field(min_length=1, max_length=255)
    criticality: Literal["low", "medium", "high", "critical"]
    label: str = Field("", max_length=100)
    name: str = Field("", max_length=150)
    category: Literal[
        "server",
        "workstation",
        "network",
        "webapp",
        "database",
        "cloud",
        "identity",
        "custom",
    ] = "server"
    os: str = Field("", max_length=100)
    owner: str = Field("", max_length=100)
    environment: Literal["production", "staging", "development", "test"] = "production"
    tags: list[str] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def normalise(self):
        self.tags = sorted({t.strip().lower()[:40] for t in self.tags if t.strip()})
        self.name = self.name or self.value
        if self.kind == "ip":
            self.value = str(ip_address(self.value))
        elif self.kind == "network":
            self.value = str(ip_network(self.value, strict=False))
        else:
            self.value = self.value.lower()
        return self


def load_feed_file(c, path=None):
    """Import a local indicator file into verified IOCs.

    Accepts one indicator per line (IP or CIDR, ``#`` comments allowed) or a
    JSON list of objects with kind/value/confidence/severity/description.
    Returns the number of new or refreshed indicators.
    """
    path = path or os.getenv("INTEL_FILE")
    if not path or not Path(path).is_file():
        return 0
    text = Path(path).read_text(encoding="utf-8")[:20_000_000]
    source = "file:" + Path(path).name[:80]
    entries = []
    if text.lstrip().startswith("["):
        for x in json.loads(text)[:100000]:
            if isinstance(x, dict) and x.get("kind") and x.get("value"):
                entries.append(x)
    else:
        for line in text.splitlines()[:100000]:
            v = line.split("#", 1)[0].strip()
            if v:
                entries.append(dict(kind="network" if "/" in v else "ip", value=v))
    count = 0
    for x in entries:
        try:
            item = IocIn(
                kind=x["kind"],
                value=str(x["value"]),
                confidence=int(x.get("confidence", 80)),
                severity=x.get("severity", "Yüksek"),
                description=str(x.get("description", ""))[:500],
                source=source,
                days=None,
            )
        except (ValueError, TypeError):
            continue
        upsert(c, item, "feed")
        count += 1
    return count


def upsert(c, data, actor):
    expires = (
        datetime.now(timezone.utc) + timedelta(days=data.days) if data.days else None
    )
    row = c.execute(
        sa.select(iocs.c.id).where(
            iocs.c.kind == data.kind,
            iocs.c.value == data.value,
            iocs.c.source == data.source,
        )
    ).first()
    values = dict(
        provenance="verified",
        confidence=data.confidence,
        severity=data.severity,
        description=data.description or None,
        active=True,
        expires=expires,
    )
    if row:
        c.execute(iocs.update().where(iocs.c.id == row.id).values(**values))
        return row.id
    return c.execute(
        iocs.insert().values(
            kind=data.kind,
            value=data.value,
            source=data.source,
            created_by=actor,
            **values,
        )
    ).inserted_primary_key[0]


def register(m):
    app = m.app

    @app.put("/api/intel/hash-exempt")
    def change_exempt(data: HashExempt, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            if c.dialect.name != "postgresql":
                raise HTTPException(501, "PostgreSQL")
            c.execute(extra_settings.update().values(hash_exempt=data.values))
            req.state.target = f"hash exceptions={len(data.values)}"
            m.record(c, req, 200)
        req.state.logged = True
        return data

    @app.get("/api/intel/hash-exempt")
    def exemptions():
        with m.db.connect() as c:
            if c.dialect.name != "postgresql":
                raise HTTPException(501, "PostgreSQL")
            return dict(values=c.scalar(sa.select(extra_settings.c.hash_exempt)))

    @app.get("/api/intel/iocs/{iid}/history")
    def hash_matches(
        iid: int,
        before: int | None = Query(None, gt=0),
        days: int = Query(30, ge=1, le=90),
    ):
        with m.db.connect() as c:
            if c.dialect.name != "postgresql":
                raise HTTPException(501, "PostgreSQL")
            item = c.execute(
                sa.select(iocs).where(iocs.c.id == iid, iocs.c.kind.in_(HASHES))
            ).first()
            if not item:
                raise HTTPException(404, "Hash IOC")
            c.exec_driver_sql("SET LOCAL statement_timeout = '3s'")
            q = sa.select(e.c.raw_id, e.c.occurred_at, e.c.host).where(
                e.c.occurred_at >= datetime.now(timezone.utc) - timedelta(days=days),
                sa.func.lower(e.c.attributes[item.kind].as_string()) == item.value,
            )
            if before:
                q = q.where(e.c.raw_id < before)
            rows = c.execute(q.order_by(e.c.raw_id.desc()).limit(101)).mappings().all()
            return dict(items=rows[:100], more=len(rows) > 100)

    @app.get("/api/intel/iocs")
    def list_iocs(
        q: str = Query("", max_length=200),
        provenance: Literal["verified", "heuristic"] | None = None,
        active: bool | None = None,
        page: int = Query(1, ge=1, le=100000),
        size: int = Query(50, ge=1, le=200),
    ):
        query = sa.select(iocs)
        if q:
            query = query.where(
                sa.func.lower(iocs.c.value).contains(q.lower(), autoescape=True)
            )
        if provenance:
            query = query.where(iocs.c.provenance == provenance)
        if active is not None:
            query = query.where(iocs.c.active == active)
        with m.db.connect() as c:
            total = c.scalar(sa.select(sa.func.count()).select_from(query.subquery()))
            rows = c.execute(
                query.order_by(iocs.c.id.desc()).limit(size).offset((page - 1) * size)
            ).all()
        return dict(items=[plain(x) for x in rows], total=total, page=page, size=size)

    @app.post("/api/intel/iocs")
    def add_ioc(data: IocIn, req: Request):
        with m.db.begin() as c:
            iid = upsert(c, data, req.state.actor)
            req.state.target = f"#{iid} {data.kind} {data.value}"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(id=iid)

    @app.post("/api/intel/iocs/{iid}/deactivate")
    def deactivate(iid: int, req: Request):
        with m.db.begin() as c:
            if not c.execute(
                iocs.update().where(iocs.c.id == iid).values(active=False)
            ).rowcount:
                raise HTTPException(404, "Gösterge bulunamadı")
            req.state.target = f"#{iid}"
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @app.post("/api/intel/reload")
    def reload_feed(req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            n = load_feed_file(c)
            req.state.target = f"INTEL_FILE {n}"
            m.record(c, req, 200)
        req.state.logged = True
        return dict(imported=n)

    @app.get("/api/intel/sources")
    def sources():
        path = os.getenv("INTEL_FILE")
        with m.db.connect() as c:
            counts = {
                (p, s): n
                for p, s, n in c.execute(
                    sa.select(iocs.c.provenance, iocs.c.source, sa.func.count())
                    .where(iocs.c.active)
                    .group_by(iocs.c.provenance, iocs.c.source)
                )
            }
        return dict(
            sources=[
                dict(
                    name="Analist girişi",
                    kind="manual",
                    provenance="verified",
                    configured=True,
                ),
                dict(
                    name="Yerel gösterge dosyası (INTEL_FILE)",
                    kind="file",
                    provenance="verified",
                    configured=bool(path and Path(path).is_file()),
                ),
                dict(
                    name="Yerel IP konum/itibar eşlemesi (IP_FEED)",
                    kind="env",
                    provenance="verified",
                    configured=bool(os.getenv("IP_FEED")),
                ),
                dict(
                    name="CyberShield yanıt izleme listesi",
                    kind="internal",
                    provenance="heuristic",
                    configured=True,
                ),
            ],
            counts=[
                dict(provenance=p, source=s, active=n)
                for (p, s), n in sorted(counts.items())
            ],
            external=False,
        )

    @app.get("/api/intel/ip/{value}")
    def ip_context(value: str):
        try:
            addr = str(ip_address(value))
        except ValueError:
            raise HTTPException(422, "Geçersiz IP")
        from .engine import ioc_index, match_ioc
        from .insights import ins

        with m.db.connect() as c:
            now = datetime.now(timezone.utc)
            live = c.execute(
                sa.select(iocs).where(
                    iocs.c.active,
                    sa.or_(iocs.c.expires.is_(None), iocs.c.expires > now),
                )
            ).all()
            matches = []
            for prov in ("verified", "heuristic"):
                hit = match_ioc(
                    ioc_index([x for x in live if x.provenance == prov]), ip=addr
                )
                if hit:
                    matches.append(plain(hit))
            col = e.c.src_ip
            val = sa.cast(addr, col.type) if c.dialect.name == "postgresql" else addr
            stats = c.execute(
                sa.select(
                    sa.func.count(),
                    sa.func.min(e.c.occurred_at),
                    sa.func.max(e.c.occurred_at),
                ).where(col == val)
            ).one()
            enrich = c.execute(
                sa.select(ins.c.location, ins.c.reputation)
                .join(e, e.c.raw_id == ins.c.raw_id)
                .where(col == val, ins.c.reputation.is_not(None))
                .limit(1)
            ).first()
            related = [
                dict(plain(x), title=describe(x.rule)["title"])
                for x in c.execute(
                    sa.select(
                        alerts.c.id,
                        alerts.c.rule,
                        alerts.c.severity,
                        alerts.c.risk_score,
                        alerts.c.occurred_at,
                        cases.c.status,
                    )
                    .join(cases, cases.c.id == alerts.c.id)
                    .where(alerts.c.group_key == addr)
                    .order_by(alerts.c.id.desc())
                    .limit(20)
                )
            ]
        return dict(
            ip=addr,
            indicators=matches,
            verified=any(x["provenance"] == "verified" for x in matches),
            reputation=dict(
                location=enrich.location,
                risk=enrich.reputation,
                provenance="verified",
                source="IP_FEED",
            )
            if enrich
            else None,
            history=dict(
                events=stats[0], first=stats[1], last=stats[2], alerts=related
            ),
            assessment="heuristic" if related else None,
        )

    @app.get("/api/intel/mitre")
    def mitre():
        techniques = {}
        for rule, meta in RULES.items():
            for t in meta["mitre"]:
                techniques.setdefault(t["id"], dict(t, rules=[]))["rules"].append(rule)
        with m.db.connect() as c:
            counts = dict(
                c.execute(
                    sa.select(alerts.c.rule, sa.func.count()).group_by(alerts.c.rule)
                ).all()
            )
        for t in techniques.values():
            t["alerts"] = sum(counts.get(r, 0) for r in t["rules"])
        return dict(
            techniques=sorted(techniques.values(), key=lambda t: t["id"]),
            mapping="heuristic",
        )

    @app.get("/api/catalog")
    def catalog():
        return {k: describe(k) for k in RULES}

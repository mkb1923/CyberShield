"""Offline, operator-attributed ATT&CK extracts. No external lookups."""

from typing import Annotated
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator, ValidationError
import sqlalchemy as sa
from .catalog import RULES
from .intel import extra_settings
from .schema_v8 import alerts, cases
from .tenancy import ORG


class Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    id: str = Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")
    name: str = Field(min_length=1, max_length=180)
    tactics: list[Annotated[str, Field(min_length=1, max_length=70)]] = Field(
        min_length=1, max_length=20
    )
    description: str = Field(min_length=1, max_length=3000)
    revoked: bool = False
    deprecated: bool = False


class Catalog(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    version: str = Field(min_length=1, max_length=48)
    source: str = Field(min_length=3, max_length=300)
    techniques: list[Entry] = Field(min_length=1, max_length=1500)

    @model_validator(mode="after")
    def unique(self):
        ids = {x.id for x in self.techniques}
        if len(ids) != len(self.techniques) or any(
            x.split(".")[0] not in ids for x in ids
        ):
            raise ValueError("duplicate or missing parent")
        return self


def register(m):
    @m.app.put("/api/intel/attack-catalog")
    async def load(req: Request):
        from starlette.concurrency import run_in_threadpool

        raw = bytearray()
        async for piece in req.stream():
            if len(raw) + len(piece) > 1048576:
                raise HTTPException(413, "1 MiB")
            raw.extend(piece)
        try:
            cat = Catalog.model_validate_json(raw)
            if "\x00" in str(cat.model_dump_json().replace("\\u0000", "\x00")):
                raise ValueError()
        except (ValueError, ValidationError):
            raise HTTPException(422, "Invalid catalog, duplicate ID or missing parent")

        def save():
            with m.db.begin() as c:
                m.lock_admin(c, req)
                if c.dialect.name != "postgresql":
                    raise HTTPException(501, "PostgreSQL")
                c.execute(
                    extra_settings.update().values(attack_catalog=cat.model_dump())
                )
                req.state.target = f"ATT&CK {cat.version} ({len(cat.techniques)})"
                m.record(c, req, 200)
            req.state.logged = True
            return dict(version=cat.version, entries=len(cat.techniques))

        return await run_in_threadpool(save)


def coverage(c):
    from . import correlation, custom_rules, detection

    stored = (
        c.scalar(sa.select(extra_settings.c.attack_catalog))
        if c.dialect.name == "postgresql"
        else None
    )
    techniques = {}
    disabled = set(detection.current(c).config.get("disabled", []))
    disabled.update(set(correlation.CORR) - set(correlation.config(c).enabled))
    for rule, meta in RULES.items():
        for t in meta["mitre"]:
            techniques.setdefault(t["id"], dict(t, rules=[]))["rules"].append(rule)
    for definition, _ in custom_rules.active(c):
        for tid in definition.mitre:
            techniques.setdefault(tid, dict(id=tid, name="", tactic="", rules=[]))[
                "rules"
            ].append(custom_rules.rule_name(ORG.get(), definition.key))
    for entry in (stored or {}).get("techniques", []):
        item = techniques.setdefault(entry["id"], dict(rules=[]))
        item.update(entry, tactic=", ".join(entry["tactics"]), catalog_entry=True)
    counts = {
        r: (n, inc)
        for r, n, inc in c.execute(
            sa.select(
                alerts.c.rule,
                sa.func.count(),
                sa.func.count(
                    sa.distinct(sa.func.coalesce(cases.c.parent, cases.c.id))
                ),
            )
            .join(cases, cases.c.id == alerts.c.id)
            .group_by(alerts.c.rule)
        )
    }
    for t in techniques.values():
        t["configured_rules"] = (
            sorted(set(t["rules"]) - disabled)
            if not (t.get("revoked") or t.get("deprecated"))
            else []
        )
        t["alerts"] = sum(counts.get(r, (0, 0))[0] for r in set(t["rules"]))
        t["incidents_by_rule"] = {r: counts.get(r, (0, 0))[1] for r in set(t["rules"])}
        t["validated"] = None
    return dict(
        techniques=sorted(techniques.values(), key=lambda t: t["id"]),
        mapping="heuristic",
        catalog_version=(stored or {}).get("version"),
        source=(stored or {}).get("source"),
    )

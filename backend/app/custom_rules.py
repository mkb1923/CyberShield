"""Declarative, versioned detection rules (V9).

A custom rule is data, never code: conditions use the same fields and
operators as threat hunting, events are grouped by one entity field and the
rule fires when the number of matching events (or distinct values of a second
field) inside a sliding window reaches the threshold. Every change creates a
new version; rollback re-publishes an older definition as a new version.
"""

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .catalog import TERMINAL, RULES
from .hunt import Cond, matches
from .schema_v3 import e
from .schema_v8 import alerts, cases
from .schema_v9 import detection_rules as dr
from .tenancy import ORG
from .util import aware

Severity = Literal["Düşük", "Orta", "Yüksek", "Kritik"]
WEIGHT = {"Düşük": 15, "Orta": 35, "Yüksek": 55, "Kritik": 75}


class Definition(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    key: str = Field(pattern=r"^[a-z][a-z0-9_]{2,40}$")
    title: str = Field(min_length=3, max_length=120)
    description: str = Field("", max_length=1000)
    category: str = Field("custom", pattern=r"^[a-z_]{3,30}$")
    severity: Severity = "Orta"
    mitre: list[str] = Field(default_factory=list, max_length=10)
    conditions: list[Cond] = Field(min_length=1, max_length=10)
    match: Literal["all", "any"] = "all"
    group_by: Literal["src_ip", "account", "host"]
    distinct: Literal["src_ip", "account", "host", "action"] | None = None
    threshold: int = Field(ge=1, le=100000)
    window_seconds: int = Field(ge=10, le=86400)

    @field_validator("mitre")
    @classmethod
    def techniques(cls, v):
        for t in v:
            if not re.fullmatch(r"T\d{4}(\.\d{3})?", t):
                raise ValueError(f"Geçersiz MITRE tekniği: {t}")
        return v


class Publish(BaseModel):
    model_config = ConfigDict(extra="forbid")
    definition: Definition
    enabled: bool = True
    note: str = Field("", max_length=300)


class TestRun(BaseModel):
    model_config = ConfigDict(extra="forbid")
    definition: Definition
    events: list[dict] = Field(min_length=1, max_length=2000)


def rule_name(org, key):
    # The organization id keeps alert rule names unique across tenants.
    return f"custom:{org}:{key}"


def evaluate(d, events, fresh=None):
    """Return {group: (observed, [event ids])} for groups that reach the threshold.

    ``events`` are dicts with occurred_at (aware datetime), the entity fields
    and an ``id``. Uses a sliding window over event time.
    """
    hits = [
        x
        for x in events
        if (all if d.match == "all" else any)(matches(c, x) for c in d.conditions)
    ]
    groups = defaultdict(list)
    for x in hits:
        if x.get(d.group_by) not in (None, ""):
            groups[str(x[d.group_by])].append(x)
    span = timedelta(seconds=d.window_seconds)
    out = {}
    for key, items in groups.items():
        items.sort(key=lambda x: x["occurred_at"])
        lo = 0
        # Keep the earliest maximum that includes a newly processed event.
        # A larger historical peak must not mask a smaller fresh detection.
        best, left, right = 0, 0, 0
        counts = defaultdict(int)
        last_fresh = -1
        for hi, item in enumerate(items):
            if fresh is None or item["id"] in fresh:
                last_fresh = hi
            if d.distinct and item.get(d.distinct):
                counts[str(item[d.distinct])] += 1
            while item["occurred_at"] - items[lo]["occurred_at"] > span:
                if d.distinct and items[lo].get(d.distinct):
                    key_out = str(items[lo][d.distinct])
                    counts[key_out] -= 1
                    if not counts[key_out]:
                        del counts[key_out]
                lo += 1
            n = len(counts) if d.distinct else hi - lo + 1
            if last_fresh >= lo and n > best:
                best, left, right = n, lo, hi + 1
        if best >= d.threshold:
            out[key] = (best, [x["id"] for x in items[left:right]])
    return out


def confidence(d, observed):
    import math

    return int(min(90, 55 + 8 * math.log2(max(1.0, observed / d.threshold))))


def active(c):
    return [
        (Definition.model_validate(r.definition), r.version)
        for r in c.execute(sa.select(dr).where(dr.c.current, dr.c.enabled))
    ]


class RuleWindowCapacity(RuntimeError):
    """Retry through the worker instead of committing partial results."""


def persisted_matches(c, d, fresh, start, end):
    from itertools import groupby, islice

    col = e.c[d.group_by]
    touched = sa.select(col).where(e.c.raw_id.in_(fresh), col.is_not(None)).distinct()
    stmt = (
        sa.select(
            e.c.raw_id,
            e.c.occurred_at,
            e.c.src_ip,
            e.c.account,
            e.c.host,
            e.c.action,
            e.c.outcome,
        )
        .where(col.in_(touched), e.c.occurred_at.between(start, end))
        .order_by(col, e.c.occurred_at, e.c.raw_id)
    )
    with c.execute(stmt.execution_options(yield_per=1024)) as cursor:
        for key, group in groupby(cursor.mappings(), key=lambda x: x[d.group_by]):
            events = [
                dict(
                    x,
                    id=x["raw_id"],
                    occurred_at=aware(x["occurred_at"]),
                    src_ip=str(x["src_ip"]) if x["src_ip"] else None,
                )
                for x in islice(group, 100001)
            ]
            if len(events) > 100000:
                raise RuleWindowCapacity()
            for name, (observed, ids) in evaluate(d, events, fresh).items():
                # Prevent exceeding PostgreSQL parameter limits for a single alert.
                if len(ids) > 30000:
                    raise RuleWindowCapacity()
                yield name, (observed, ids)


def run(c, rules, version, fresh_ids):
    """Evaluate enabled custom rules against the events of one batch."""
    from .engine import raise_alert

    defs = active(c)
    if not defs or not fresh_ids:
        return []
    bounds = c.execute(
        sa.select(sa.func.min(e.c.occurred_at), sa.func.max(e.c.occurred_at)).where(
            e.c.raw_id.in_(fresh_ids)
        )
    ).one()
    if not bounds[0]:
        return []
    out = []
    fresh = set(fresh_ids)
    for d, ver in defs:
        span = timedelta(seconds=d.window_seconds)
        for key, (observed, ids) in persisted_matches(
            c, d, fresh, aware(bounds[0]) - span, aware(bounds[1]) + span
        ):
            weight = WEIGHT[d.severity]
            out.append(
                raise_alert(
                    c,
                    rules,
                    version,
                    rule_name(ORG.get(), d.key),
                    d.group_by,
                    key,
                    ids,
                    observed,
                    d.threshold,
                    weight,
                    confidence(d, observed),
                    dict(
                        explanation=f"{d.title}: {d.group_by} {key} için {d.window_seconds} sn içinde {observed} eşleşme (eşik {d.threshold}).",
                        title=d.title,
                        mitre=d.mitre,
                        custom_rule=dict(key=d.key, version=ver),
                    ),
                    accumulate=False,
                )
            )
    return out


def register(m):
    @m.app.get("/api/rules/custom")
    def list_custom():
        since = datetime.now(timezone.utc) - timedelta(days=30)
        org = ORG.get()
        with m.db.connect() as c:
            items = [
                dict(x)
                for x in c.execute(
                    sa.select(dr).where(dr.c.current).order_by(dr.c.key)
                ).mappings()
            ]
            counts = dict(
                c.execute(
                    sa.select(alerts.c.rule, sa.func.count())
                    .where(
                        alerts.c.rule.like(f"custom:{org}:%"),
                        alerts.c.detected_at >= since,
                    )
                    .group_by(alerts.c.rule)
                ).all()
            )
        for x in items:
            x["alerts_30d"] = counts.get(rule_name(org, x["key"]), 0)
        return dict(
            items=items,
            builtin=[
                dict(key=k, title=v["title"], category=v["category"])
                for k, v in RULES.items()
                if k != "manual_report"
            ],
        )

    @m.app.get("/api/rules/custom/{key}")
    def versions(key: str):
        with m.db.connect() as c:
            rows = [
                dict(x)
                for x in c.execute(
                    sa.select(dr).where(dr.c.key == key).order_by(dr.c.version.desc())
                ).mappings()
            ]
        if not rows:
            raise HTTPException(404, "Kural bulunamadı")
        return rows

    def publish(c, req, d, enabled, note):
        last = (
            c.execute(
                sa.select(dr.c.version)
                .where(dr.c.key == d.key)
                .order_by(dr.c.version.desc())
                .limit(1)
                .with_for_update()
            ).scalar()
            or 0
        )
        c.execute(
            dr.update().where(dr.c.key == d.key, dr.c.current).values(current=False)
        )
        c.execute(
            dr.insert().values(
                key=d.key,
                version=last + 1,
                definition=d.model_dump(),
                enabled=enabled,
                current=True,
                author=req.state.actor,
                note=note,
            )
        )
        req.state.target = f"{d.key} v{last + 1} enabled={enabled}"
        req.state.category = "rules"
        req.state.resource = f"rule:{d.key}"
        m.record(c, req, 200)
        req.state.logged = True
        return last + 1

    @m.app.post("/api/rules/custom")
    def save_custom(data: Publish, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            version = publish(c, req, data.definition, data.enabled, data.note)
        return dict(key=data.definition.key, version=version)

    @m.app.post("/api/rules/custom/{key}/toggle")
    def toggle(key: str, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            row = c.execute(sa.select(dr).where(dr.c.key == key, dr.c.current)).first()
            if not row:
                raise HTTPException(404, "Kural bulunamadı")
            version = publish(
                c,
                req,
                Definition.model_validate(row.definition),
                not row.enabled,
                "etkinlik değişti",
            )
        return dict(version=version, enabled=not row.enabled)

    @m.app.post("/api/rules/custom/{key}/rollback/{version}")
    def rollback(key: str, version: int, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            row = c.execute(
                sa.select(dr).where(dr.c.key == key, dr.c.version == version)
            ).first()
            if not row:
                raise HTTPException(404, "Sürüm bulunamadı")
            new = publish(
                c,
                req,
                Definition.model_validate(row.definition),
                row.enabled,
                f"v{version} sürümüne geri dönüldü",
            )
        return dict(version=new)

    @m.app.post("/api/rules/sigma/preview")
    async def sigma_preview(req: Request):
        import json
        import yaml
        from .sigma import translate

        raw = bytearray()
        async for part in req.stream():
            if len(raw) + len(part) > 65536:
                raise HTTPException(413, "64 KiB")
            raw.extend(part)
        try:
            text = json.loads(raw)
            if not isinstance(text, str):
                raise ValueError("Expected YAML string")
            return translate(text)
        except (
            yaml.YAMLError,
            UnicodeError,
            RecursionError,
            TypeError,
            json.JSONDecodeError,
        ):
            raise HTTPException(422, "Invalid YAML or JSON")
        except ValueError as exc:
            raise HTTPException(
                422,
                str(exc)[:160]
                if type(exc) is ValueError
                else "Invalid normalized rule",
            )

    @m.app.post("/api/rules/custom/test")
    def test(data: TestRun):
        """Dry-run a definition against synthetic events; nothing is stored."""
        events = []
        for i, x in enumerate(data.events, 1):
            try:
                t = datetime.fromisoformat(
                    str(x.get("occurred_at") or x.get("timestamp")).replace(
                        "Z", "+00:00"
                    )
                )
            except ValueError:
                raise HTTPException(422, f"{i}. olayın zamanı geçersiz")
            events.append(
                dict(
                    {
                        k: x.get(k)
                        for k in ("src_ip", "account", "host", "action", "outcome")
                    },
                    id=i,
                    occurred_at=aware(t),
                )
            )
        fired = evaluate(data.definition, events)
        matched = sum(
            1
            for x in events
            if (all if data.definition.match == "all" else any)(
                matches(c, x) for c in data.definition.conditions
            )
        )
        return dict(
            matched_events=matched,
            alerts=[
                dict(group=k, observed=v[0], events=v[1]) for k, v in fired.items()
            ],
        )

    @m.app.get("/api/rules/stats")
    def stats(days: int = 30):
        """Per-rule effectiveness from real alerts and analyst verdicts."""
        days = max(1, min(days, 365))
        since = datetime.now(timezone.utc) - timedelta(days=days)
        with m.db.connect() as c:
            rows = c.execute(
                sa.select(
                    alerts.c.rule,
                    sa.func.count().label("alerts"),
                    sa.func.avg(alerts.c.confidence).label("confidence"),
                    sa.func.sum(
                        sa.case((cases.c.status.in_(TERMINAL), 1), else_=0)
                    ).label("closed"),
                    sa.func.sum(
                        sa.case((cases.c.verdict == "false_positive", 1), else_=0)
                    ).label("false_positive"),
                    sa.func.sum(
                        sa.case((cases.c.verdict == "true_positive", 1), else_=0)
                    ).label("true_positive"),
                    sa.func.sum(alerts.c.duplicates).label("suppressed"),
                )
                .join(cases, cases.c.id == alerts.c.id)
                .where(alerts.c.detected_at >= since, alerts.c.rule != "manual_report")
                .group_by(alerts.c.rule)
                .order_by(sa.func.count().desc())
            ).mappings()
            out = []
            for x in rows:
                x = dict(x)
                judged = (x["false_positive"] or 0) + (x["true_positive"] or 0)
                x["confidence"] = round(float(x["confidence"] or 0), 1)
                x["precision"] = (
                    round((x["true_positive"] or 0) / judged, 2) if judged else None
                )
                out.append(x)
        return dict(days=days, items=out)

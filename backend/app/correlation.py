"""Detection and correlation V4: configurable defensive correlations over
stored alerts and events, false-positive suppressions and rule quality.

Every correlation alert lists its evidence: the contributing alert ids with
rule, time and source kind (or the counts it compared), plus the parameters
used. Correlations only read data already stored for the organization; they
never contact external systems. Analyst verdicts are reported as analyst
feedback, not as verified ground truth.
"""

import ipaddress
import statistics
from math import ceil
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import weakref

import sqlalchemy as sa
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from .catalog import TERMINAL
from .schema_v3 import b, e, r
from .schema_v4 import links
from .schema_v8 import alerts, cases
from .tenancy import ORG
from .util import aware

meta = sa.MetaData()
C = sa.Column
T = sa.DateTime(timezone=True)

suppressions = sa.Table(
    "suppressions",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("org_id", sa.Integer, nullable=False, server_default="1"),
    C("rule", sa.String(60), nullable=False),
    C("dimension", sa.String(30), nullable=False),
    C("group_key", sa.String(255), nullable=False),
    C("reason", sa.String(300), nullable=False),
    C("created_by", sa.String(50), nullable=False),
    C("created_at", T, nullable=False),
    C("until", T, nullable=False),
    C("hits", sa.Integer, nullable=False, server_default="0"),
    C("source_alert", sa.Integer),
)

ACCESS = {"brute_force", "password_spraying", "credential_stuffing"}
FOOTHOLD = {"success_after_failures", "new_source_login", "unusual_login_time"}
POST = {"privilege_change", "admin_tampering", "service_install"}
CORR = (
    "auth_pressure",
    "corr_multi_stage_auth",
    "corr_multi_account_source",
    "corr_account_risk_escalation",
    "corr_admin_activity",
    "corr_recurring_activity",
    "corr_cross_source",
    "corr_baseline_shift",
)


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: list[str] = Field(
        default_factory=lambda: list(CORR[1:]), max_length=len(CORR)
    )
    pressure_minutes: int = Field(60, ge=10, le=1440)
    pressure_failures: int = Field(12, ge=5, le=1000)
    pressure_followup: int = Field(5, ge=3, le=100)
    pressure_peers: int = Field(4, ge=2, le=100)
    # V13 long window: failures from sources unfamiliar to the account.
    pressure_long_hours: int = Field(24, ge=1, le=168)
    pressure_long_failures: int = Field(8, ge=4, le=1000)
    pressure_long_accounts: int = Field(6, ge=3, le=1000)
    window_hours: int = Field(24, ge=1, le=168)
    cooldown_minutes: int = Field(0, ge=0, le=10080)
    accounts_threshold: int = Field(5, ge=2, le=1000)
    admin_threshold: int = Field(3, ge=2, le=100)
    risk_threshold: int = Field(150, ge=50, le=1000)
    recurring_days: int = Field(14, ge=3, le=90)
    recurring_threshold: int = Field(3, ge=2, le=60)
    baseline_days: int = Field(14, ge=7, le=60)
    baseline_factor: float = Field(4.0, ge=1.5, le=100)
    min_active_days: int = Field(7, ge=3, le=60)
    host_baseline: int = Field(0, ge=0, le=1)
    behavior_weight: int = Field(5, ge=0, le=15)
    baseline_min: int = Field(30, ge=5, le=100000)


settings_corr = sa.Table(
    "settings",
    sa.MetaData(),
    C("id", sa.Integer, primary_key=True),
    C("correlations", sa.JSON),
)


def config(c):
    raw = c.scalar(sa.select(settings_corr.c.correlations))
    if raw is None:
        # Not configured: correlations stay off, so an upgrade does not
        # change existing alert volumes. Administrators enable them.
        return Config(enabled=[])
    try:
        cfg = Config(**(raw or {}))
    except Exception:
        cfg = Config(enabled=[])
    cfg.enabled = [x for x in cfg.enabled if x in CORR]
    return cfg


def _active_suppressions(c, now):
    """Active suppressions of this transaction's organization, read once.

    Cached per transaction (RLS scopes the read to the organization); the
    worker checks thousands of candidate groups per batch and almost none are
    suppressed, so one SELECT replaces one UPDATE per candidate.
    """
    from .tenancy import current

    tx = c.get_transaction()
    org = current()
    cache = c.info.get("cs_suppressions")
    # A weak reference (not id()) so a later transaction never reuses the set.
    if cache is None or cache[0]() is not tx or cache[1] != org:
        rows = c.execute(
            sa.select(
                suppressions.c.rule, suppressions.c.dimension, suppressions.c.group_key
            ).where(suppressions.c.until > now)
        ).all()
        cache = (weakref.ref(tx), org, {tuple(x) for x in rows})
        c.info["cs_suppressions"] = cache
    return cache[2]


def suppressed(c, rule, dimension, key):
    """True (and counted) when an active analyst suppression matches."""
    now = datetime.now(timezone.utc)
    key = str(key)[:255]
    if (rule, dimension, key) not in _active_suppressions(c, now):
        return False
    return bool(
        c.execute(
            suppressions.update()
            .where(
                suppressions.c.rule == rule,
                suppressions.c.dimension == dimension,
                suppressions.c.group_key == key,
                suppressions.c.until > now,
            )
            .values(hits=suppressions.c.hits + 1)
        ).rowcount
    )


class CorrelationCapacity(RuntimeError):
    """Excess work is retried and surfaced by the ingestion queue."""


def _related(c, col, key, since, until):
    """Alerts linked to events where ``col == key`` and the incident's event
    time is within the window. One row per (alert, source kind)."""
    rows = c.execute(
        sa.select(
            alerts.c.id,
            alerts.c.rule,
            sa.func.coalesce(alerts.c.risk_score, alerts.c.score).label("risk"),
            sa.func.min(e.c.occurred_at).label("first"),
            sa.func.max(e.c.occurred_at).label("last"),
            b.c.kind,
            cases.c.status,
        )
        .select_from(
            alerts.join(links, links.c.alert_id == alerts.c.id)
            .join(e, e.c.raw_id == links.c.raw_id)
            .join(r, r.c.id == e.c.raw_id)
            .join(b, b.c.id == r.c.batch)
            .join(cases, cases.c.id == alerts.c.id)
        )
        .where(
            col == key,
            e.c.occurred_at.between(since, until),
            alerts.c.rule.not_like("corr_%"),
        )
        .group_by(
            alerts.c.id,
            alerts.c.rule,
            alerts.c.risk_score,
            alerts.c.score,
            b.c.kind,
            cases.c.status,
        )
        .order_by(sa.func.max(e.c.occurred_at).desc(), alerts.c.id.desc(), b.c.kind)
        .limit(10001)
    ).all()
    if len(rows) > 10000:
        raise CorrelationCapacity()
    return rows


def _norm(value):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return str(value)


def _alerted(c, col, keys, since, until):
    """Keys (as strings) that have at least one linked non-correlation alert
    with an event in [since, until]. Keys without one cannot produce a
    correlation, so the per-key window queries are skipped for them."""
    found = set()
    keys = sorted(keys, key=str)
    if not keys:
        return found
    for i in range(0, len(keys), 1000):
        found.update(
            _norm(x)
            for x in c.execute(
                sa.select(col)
                .distinct()
                .select_from(
                    e.join(links, links.c.raw_id == e.c.raw_id).join(
                        alerts, alerts.c.id == links.c.alert_id
                    )
                )
                .where(
                    col.in_(keys[i : i + 1000]),
                    e.c.occurred_at.between(since, until),
                    alerts.c.rule.not_like("corr_%"),
                )
            ).scalars()
        )
    return found


def _windows(c, col, key, times, span):
    """Replay both fresh boundaries and the first/last linked observation
    of each alert and source within one span after a touched event.
    """
    times = sorted(set(times))
    query = (
        sa.select(sa.func.min(e.c.occurred_at), sa.func.max(e.c.occurred_at))
        .select_from(
            e.join(links, links.c.raw_id == e.c.raw_id)
            .join(alerts, alerts.c.id == links.c.alert_id)
            .join(r, r.c.id == e.c.raw_id)
            .join(b, b.c.id == r.c.batch)
        )
        .where(
            col == key,
            e.c.occurred_at.between(times[0], times[-1] + span),
            alerts.c.rule.not_like("corr_%"),
        )
        .group_by(links.c.alert_id, b.c.kind)
        .limit(10001)
    )
    rows = c.execute(query).all()
    if len(rows) > 10000:
        raise CorrelationCapacity()
    from bisect import bisect_right

    ends = {times[0], times[-1]}
    for pair in rows:
        for value in pair:
            stamp = aware(value)
            idx = bisect_right(times, stamp) - 1
            if idx >= 0 and stamp - times[idx] <= span:
                ends.add(stamp)
    if len(ends) > 2048:
        raise CorrelationCapacity()
    return sorted(ends)


def _chain(rows):
    """Strongest ordered chain. Use one observed witness per stage."""
    before = min(
        (x for x in rows if x.rule in ACCESS),
        key=lambda x: (aware(x.first), x.id),
        default=None,
    )
    after = max(
        (x for x in rows if x.rule in POST),
        key=lambda x: (aware(x.last), x.id),
        default=None,
    )
    best = []
    for pivot in sorted(
        (x for x in rows if x.rule in FOOTHOLD), key=lambda x: (aware(x.first), x.id)
    ):
        for stamp in (aware(pivot.first), aware(pivot.last)):
            chain = [pivot]
            if before and aware(before.first) <= stamp:
                chain.insert(0, before)
            if after and aware(after.last) >= stamp:
                chain.append(after)
            if len(chain) > len(best):
                best = chain
    return best


def _anchors(c, rows, col, key, since, until):
    return list(
        c.scalars(
            sa.select(e.c.raw_id)
            .distinct()
            .select_from(e.join(links, links.c.raw_id == e.c.raw_id))
            .where(
                links.c.alert_id.in_({x.id for x in rows}),
                col == key,
                e.c.occurred_at.between(since, until),
            )
            .order_by(e.c.raw_id.desc())
            .limit(501)
        )
    )


def _evidence(rows):
    seen, out = set(), []
    for x in sorted(rows, key=lambda x: aware(x.first)):
        if (x.id, x.kind) in seen:
            continue
        seen.add((x.id, x.kind))
        out.append(
            dict(
                alert_id=x.id,
                rule=x.rule,
                first=aware(x.first).isoformat(),
                last=aware(x.last).isoformat(),
                source=x.kind,
            )
        )
    return out[:30]


def run(c, rules, version, fresh, raised):
    """Evaluate correlations for the entities touched by this batch."""
    from .catalog import confidence
    from .engine import raise_alert

    if not fresh:
        return []
    cfg = config(c)
    on = set(cfg.enabled) - set(getattr(rules, "disabled", ()))
    if not on:
        return []
    span = timedelta(hours=cfg.window_hours)
    out = []

    if "auth_pressure" in on:
        from . import pressure

        out.extend(pressure.run(c, rules, version, fresh, cfg))
        on.remove("auth_pressure")
        if not on:
            return [x for x in out if x]

    def fire(
        rule,
        dim,
        key,
        rows,
        observed,
        threshold,
        weight,
        explanation,
        extra=None,
        ids=None,
    ):
        start = (
            anchor - timedelta(days=cfg.recurring_days)
            if rule == "corr_recurring_activity"
            else since
        )
        if cfg.cooldown_minutes:
            recent = c.scalar(
                sa.select(alerts.c.id)
                .join(cases, cases.c.id == alerts.c.id)
                .where(
                    alerts.c.rule == rule,
                    alerts.c.dimension == dim,
                    alerts.c.group_key == str(key)[:255],
                    cases.c.status.in_(TERMINAL),
                    cases.c.last_seen.between(
                        anchor - timedelta(minutes=cfg.cooldown_minutes), anchor
                    ),
                )
                .limit(1)
            )
            if recent:
                return
        ids = ids or _anchors(c, rows, col, key, start, anchor)
        if not ids:
            return
        truncated = len(ids) > 500
        ids = ids[:500]
        details = dict(
            raw_links_truncated=truncated
            or (rule == "corr_baseline_shift" and observed > len(ids)),
            displayed_ids_truncated=len(ids) > 30,
            evidence_truncated=len(rows) > 30,
            group_count=len(rows),
            explanation=explanation,
            basis="correlation",
            evidence=_evidence(rows) if rows else [],
            parameters=dict(
                start=start.isoformat(),
                end=anchor.isoformat(),
                window_hours=(anchor - start).total_seconds() / 3600,
                threshold=threshold,
                cooldown_minutes=cfg.cooldown_minutes,
            ),
            raw_ids=ids[:30],
            **(extra or {}),
        )
        out.append(
            raise_alert(
                c,
                rules,
                version,
                rule,
                dim,
                key,
                ids,
                observed,
                threshold,
                weight,
                confidence(rule, observed, threshold),
                details,
            )
        )

    for dim, col in (
        ("account", e.c.account),
        ("src_ip", e.c.src_ip),
        ("host", e.c.host),
    ):
        times = defaultdict(list)
        for event in fresh:
            key = getattr(event, dim)
            if key and event.occurred_at:
                times[key].append(aware(event.occurred_at))
        keys = sorted(times, key=str) if on - {"corr_baseline_shift"} else []
        if keys:
            stamps = [t for k in keys for t in times[k]]
            hot = _alerted(c, col, keys, min(stamps) - span, max(stamps) + span)
            keys = [k for k in keys if _norm(k) in hot]
        for key in keys:
            for anchor in _windows(c, col, key, times[key], span):
                since = anchor - span
                rows = _related(c, col, key, since, anchor)
                if not rows:
                    continue
                by_rule = defaultdict(list)
                for x in rows:
                    by_rule[x.rule].append(x)
                names = set(by_rule)
                # 1. Multi-stage authentication: access -> foothold -> post-access.
                if "corr_multi_stage_auth" in on:
                    chain = _chain(rows)
                    n_stages = len(chain)
                    if n_stages >= 2:
                        fire(
                            "corr_multi_stage_auth",
                            dim,
                            key,
                            chain,
                            n_stages,
                            2,
                            70,
                            f"{key}: {n_stages} aşamalı kimlik doğrulama zinciri "
                            f"({', '.join(sorted({x.rule for x in chain}))}).",
                        )
                # 2. One source touching many accounts (events behind its alerts).
                if dim == "src_ip" and "corr_multi_account_source" in on:
                    touched = set(
                        c.scalars(
                            sa.select(sa.distinct(e.c.account))
                            .select_from(e.join(links, links.c.raw_id == e.c.raw_id))
                            .where(
                                links.c.alert_id.in_([x.id for x in rows]),
                                e.c.account.is_not(None),
                                e.c.src_ip == key,
                                e.c.occurred_at.between(since, anchor),
                            )
                        )
                    )
                    if len(touched) >= cfg.accounts_threshold:
                        fire(
                            "corr_multi_account_source",
                            dim,
                            key,
                            rows,
                            len(touched),
                            cfg.accounts_threshold,
                            60,
                            f"{key} kaynağıyla ilişkili alarmlar {len(touched)} farklı hesabı etkiliyor.",
                            dict(accounts=sorted(touched)[:50]),
                        )
                # 3. Account risk escalation: several open detections add up.
                if dim == "account" and "corr_account_risk_escalation" in on:
                    open_rows = [x for x in rows if x.status not in TERMINAL]
                    best = {}
                    for x in open_rows:
                        best[x.rule] = max(best.get(x.rule, 0), int(x.risk or 0))
                    total = sum(best.values())
                    if len(best) >= 2 and total >= cfg.risk_threshold:
                        fire(
                            "corr_account_risk_escalation",
                            dim,
                            key,
                            open_rows,
                            total,
                            cfg.risk_threshold,
                            60,
                            f"{key} hesabında {len(best)} farklı kuralın açık alarmları toplam risk {total} oluşturuyor.",
                            dict(risk_by_rule=best),
                        )
                # 4. Abnormal administrative activity volume.
                if dim in ("account", "host") and "corr_admin_activity" in on:
                    admin = [x for n in names & POST for x in by_rule[n]]
                    count = len({x.id for x in admin})
                    if count >= cfg.admin_threshold:
                        fire(
                            "corr_admin_activity",
                            dim,
                            key,
                            admin,
                            count,
                            cfg.admin_threshold,
                            55,
                            f"{key}: pencere içinde {count} yönetimsel/ayrıcalık alarmı.",
                        )
                # 5. Related alerts across ingestion sources.
                if "corr_cross_source" in on:
                    kinds = sorted({x.kind for x in rows})
                    if len(kinds) >= 2:
                        fire(
                            "corr_cross_source",
                            dim,
                            key,
                            rows,
                            len(kinds),
                            2,
                            50,
                            f"{key} için {len(kinds)} farklı kaynaktan alarm: {', '.join(kinds)}.",
                            dict(sources=kinds),
                        )
                # 6. Recurring suspicious activity over a longer window.
                if "corr_recurring_activity" in on:
                    long_rows = _related(
                        c, col, key, anchor - timedelta(days=cfg.recurring_days), anchor
                    )
                    days = sorted(
                        {aware(x.first).date().isoformat() for x in long_rows}
                    )
                    if len(days) >= cfg.recurring_threshold:
                        fire(
                            "corr_recurring_activity",
                            dim,
                            key,
                            long_rows,
                            len(days),
                            cfg.recurring_threshold,
                            45,
                            f"{key} için son {cfg.recurring_days} günde {len(days)} farklı günde şüpheli etkinlik.",
                            dict(days=days),
                        )
        if "corr_baseline_shift" in on and (
            dim == "account" or (dim == "host" and cfg.host_baseline)
        ):
            for key in sorted(times, key=str):
                for day in sorted({t.date() for t in times[key]}):
                    since = datetime.combine(
                        day, datetime.min.time(), tzinfo=timezone.utc
                    )
                    anchor = since + timedelta(days=1) - timedelta(microseconds=1)
                    _baseline(c, cfg, dim, col, key, since, anchor, fire)
    return [x for x in out if x]


def profile(cfg, history, current):
    """Robust daily activity on observed days. Coverage is not a probability."""
    if len(history) < cfg.min_active_days or current < cfg.baseline_min:
        return None
    med = statistics.median(history)
    mad = statistics.median(abs(x - med) for x in history)
    threshold = max(
        cfg.baseline_min, ceil(med * cfg.baseline_factor), ceil(med + 3 * 1.4826 * mad)
    )
    if med <= 0 or current < threshold:
        return None
    coverage = min(1, len(history) / cfg.baseline_days)
    # Headroom above threshold saturates at twice the decision threshold.
    score = min(100, round(50 * current / threshold))
    return dict(
        today=current,
        median=med,
        mad=mad,
        history_days=len(history),
        threshold_count=threshold,
        coverage_pct=round(100 * coverage),
        anomaly_score=score,
        learning_days=cfg.baseline_days,
    )


def _baseline(c, cfg, dim, col, key, since, anchor, fire):
    start = since - timedelta(days=cfg.baseline_days)
    stamp = (
        sa.func.timezone("UTC", e.c.occurred_at)
        if c.dialect.name == "postgresql"
        else e.c.occurred_at
    )
    day = sa.func.date(stamp)
    counts = {
        str(k): v
        for k, v in c.execute(
            sa.select(day, sa.func.count())
            .where(col == key, e.c.occurred_at.between(start, anchor))
            .group_by(day)
        )
    }
    current = counts.pop(str(since.date()), 0)
    stats = profile(cfg, list(counts.values()), current)
    if not stats:
        return
    ids = list(
        c.scalars(
            sa.select(e.c.raw_id)
            .where(col == key, e.c.occurred_at.between(since, anchor))
            .order_by(e.c.raw_id.desc())
            .limit(200)
        )
    )
    fire(
        "corr_baseline_shift",
        dim,
        key,
        [],
        current,
        stats["threshold_count"],
        40,
        f"{key} ({since.date()} UTC): {current} olay. {len(counts)} aktif günün medyanı {stats['median']:g}, "
        f"MAD {stats['mad']:g}, eşik {stats['threshold_count']}.",
        stats,
        ids=ids,
    )


class Suppress(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    days: int = Field(ge=1, le=90)
    reason: str = Field(min_length=5, max_length=300)


def register(m):
    from .catalog import describe

    @m.app.get("/api/correlations/config")
    def get_config():
        with m.db.connect() as c:
            cfg = config(c)
        return dict(
            cfg.model_dump(),
            defaults=Config().model_dump(),
            available=[dict(rule=x, title=describe(x)["title"]) for x in CORR],
        )

    @m.app.put("/api/correlations/config")
    def put_config(data: Config, req: Request):
        if data.min_active_days > data.baseline_days:
            raise HTTPException(422, "Asgari etkin gün sayısı öğrenme süresini aşamaz")
        unknown = set(data.enabled) - set(CORR)
        if unknown:
            raise HTTPException(422, "Bilinmeyen korelasyon")
        req.state.category = "detection"
        with m.db.begin() as c:
            before = config(c).model_dump()
            c.execute(settings_corr.update().values(correlations=data.model_dump()))
        req.state.changes = dict(before=before, after=data.model_dump())
        return data.model_dump()

    @m.app.post("/api/alerts/{aid}/suppress")
    def suppress(aid: int, data: Suppress, req: Request):
        """Analyst false-positive suppression for this rule and entity."""
        now = datetime.now(timezone.utc)
        req.state.category = "detection"
        with m.db.begin() as c:
            a = c.execute(
                sa.select(alerts.c.rule, alerts.c.dimension, alerts.c.group_key).where(
                    alerts.c.id == aid
                )
            ).first()
            if not a:
                raise HTTPException(404, "Alarm bulunamadı")
            sid = c.execute(
                suppressions.insert().values(
                    org_id=ORG.get(),
                    rule=a.rule,
                    dimension=a.dimension,
                    group_key=a.group_key,
                    reason=data.reason,
                    created_by=req.state.user["name"],
                    created_at=now,
                    until=now + timedelta(days=data.days),
                    source_alert=aid,
                )
            ).inserted_primary_key[0]
        req.state.target = f"{a.rule}:{a.group_key}"
        return dict(id=sid, until=now + timedelta(days=data.days))

    @m.app.get("/api/suppressions")
    def list_suppressions():
        with m.db.connect() as c:
            rows = c.execute(
                sa.select(suppressions).order_by(suppressions.c.id.desc()).limit(200)
            ).mappings()
            now = datetime.now(timezone.utc)
            return [dict(x, active=aware(x["until"]) > now) for x in rows]

    @m.app.delete("/api/suppressions/{sid}")
    def end_suppression(sid: int, req: Request):
        req.state.category = "detection"
        with m.db.begin() as c:
            if not c.execute(
                suppressions.update()
                .where(suppressions.c.id == sid)
                .values(until=datetime.now(timezone.utc))
            ).rowcount:
                raise HTTPException(404, "Bastırma bulunamadı")
        return {"ok": True}

    @m.app.get("/api/rules/quality")
    def quality(days: int = 30):
        """Per-rule quality metrics. Verdicts are analyst feedback, not
        verified ground truth; small samples are flagged."""
        days = max(1, min(days, 365))
        since = datetime.now(timezone.utc) - timedelta(days=days)
        top = sa.func.coalesce(cases.c.parent, cases.c.id)
        with m.db.connect() as c:
            rows = (
                c.execute(
                    sa.select(
                        alerts.c.rule,
                        sa.func.count().label("triggers"),
                        sa.func.count()
                        .filter(cases.c.status != "open")
                        .label("reviewed"),
                        sa.func.count()
                        .filter(cases.c.verdict == "true_positive")
                        .label("confirmed"),
                        sa.func.count()
                        .filter(cases.c.verdict.in_(["false_positive", "benign"]))
                        .label("false_positive_reports"),
                        sa.func.count(sa.distinct(top)).label("incidents"),
                        sa.func.sum(alerts.c.duplicates).label("deduplicated"),
                    )
                    .join(cases, cases.c.id == alerts.c.id)
                    .where(
                        alerts.c.detected_at >= since, alerts.c.rule != "manual_report"
                    )
                    .group_by(alerts.c.rule)
                    .order_by(sa.func.count().desc())
                )
                .mappings()
                .all()
            )
            hits = dict(
                c.execute(
                    sa.select(
                        suppressions.c.rule, sa.func.sum(suppressions.c.hits)
                    ).group_by(suppressions.c.rule)
                ).all()
            )
        items = []
        for x in rows:
            x = dict(x)
            judged = x["confirmed"] + x["false_positive_reports"]
            x.update(
                title=describe(x["rule"])["title"],
                per_day=round(x["triggers"] / days, 2),
                suppressed=int(hits.get(x["rule"]) or 0),
                deduplicated=int(x["deduplicated"] or 0),
                analyst_precision=round(x["confirmed"] / judged, 2) if judged else None,
                sample_note=None
                if judged >= 10
                else "10'dan az analist kararı; oran güvenilir değil",
            )
            items.append(x)
        return dict(
            days=days,
            items=items,
            qualifier="Kesinlik, analist kararlarından hesaplanır; doğrulanmış gerçek değildir.",
        )

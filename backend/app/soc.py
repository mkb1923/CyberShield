"""SOC overview, health, metrics and export endpoints.

All figures are computed from stored application data at request time.
"""

import json
import os
import time
from . import rollup
from datetime import datetime, timedelta, timezone
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Query, Request, Response

from .catalog import TERMINAL, describe
from .observability import STARTED, check_cache, check_db, metrics
from .risk import current as risk_now
from .schema_v3 import b, e, r
from .schema_v8 import actions, alerts, batches, cases, heartbeats
from .util import aware, csv_bytes, plain

RANGES = {
    "1h": (timedelta(hours=1), "minute", 5),
    "24h": (timedelta(hours=24), "hour", 1),
    "7d": (timedelta(days=7), "day", 1),
    "30d": (timedelta(days=30), "day", 1),
}
AUTH = ("login", "4624", "4625")
SERVICES = {"worker": 60, "insights": 120}


def bucket(c, col, unit):
    if c.dialect.name == "postgresql":
        return sa.func.date_trunc(unit, col)
    fmt = {
        "minute": "%Y-%m-%d %H:%M:00",
        "hour": "%Y-%m-%d %H:00:00",
        "day": "%Y-%m-%d 00:00:00",
    }[unit]
    return sa.func.strftime(fmt, col)


def as_time(v):
    if isinstance(v, str):
        v = datetime.fromisoformat(v)
    return aware(v)


def slots(now, span, unit, step):
    if unit == "minute":
        start = (now - span).replace(second=0, microsecond=0)
        start -= timedelta(minutes=start.minute % step)
        delta = timedelta(minutes=step)
    elif unit == "hour":
        start = (now - span).replace(minute=0, second=0, microsecond=0) + timedelta(
            hours=1
        )
        delta = timedelta(hours=1)
    else:
        start = (now - span).replace(
            hour=0, minute=0, second=0, microsecond=0
        ) + timedelta(days=1)
        delta = timedelta(days=1)
    out = []
    while start <= now:
        out.append(start)
        start += delta
    return out, delta


def fold(t, unit, step):
    t = as_time(t)
    if unit == "minute":
        return t.replace(second=0, microsecond=0) - timedelta(minutes=t.minute % step)
    return t


def health(m):
    db, cache = check_db(m.db), check_cache(m.cache)
    services, queue = {}, {}
    if db["ok"]:
        with m.db.connect() as c:
            now = datetime.now(timezone.utc)
            workers = []
            for row in c.execute(sa.select(heartbeats)):
                age = (now - aware(row.at)).total_seconds()
                kind = row.service.split(":", 1)[0]
                entry = dict(
                    at=aware(row.at),
                    age_seconds=round(age, 1),
                    ok=age <= SERVICES.get(kind, 120)
                    and not (row.detail or {}).get("stopped"),
                    detail=row.detail,
                )
                if row.service.startswith("worker:"):
                    # One row per worker process; stale rows of stopped
                    # workers are reported, not counted as healthy.
                    if age <= 86400:
                        workers.append(dict(entry, id=row.service[7:]))
                    best = services.get("worker")
                    if not best or (entry["ok"] and not best["ok"]):
                        services["worker"] = entry
                else:
                    services[row.service] = entry
            if "worker" in services:
                services["worker"] = dict(
                    services["worker"],
                    instances=sum(w["ok"] for w in workers),
                    workers=sorted(workers, key=lambda w: w["id"]),
                )
            for name in SERVICES:
                services.setdefault(
                    name, dict(ok=False, at=None, age_seconds=None, detail=None)
                )
            counts = dict(
                c.execute(
                    sa.select(batches.c.state, sa.func.count()).group_by(
                        batches.c.state
                    )
                ).all()
            )
            oldest = c.scalar(
                sa.select(sa.func.min(batches.c.received)).where(
                    batches.c.state == "queued"
                )
            )
            queue = dict(
                queued=counts.get("queued", 0),
                failed=counts.get("failed", 0),
                done=counts.get("done", 0),
                oldest_queued_seconds=round((now - aware(oldest)).total_seconds(), 1)
                if oldest
                else None,
            )
    ok = db["ok"] and cache["ok"]
    degraded = (
        not all(s["ok"] for s in services.values())
        or (queue.get("oldest_queued_seconds") or 0) > 60
    )
    return dict(
        status="ok" if ok and not degraded else ("degraded" if ok else "down"),
        database=db,
        cache=cache,
        services=services,
        queue=queue,
        uptime_seconds=round(time.time() - STARTED),
        version=os.getenv("APP_VERSION", "12.0.2"),
    )


def register(m):
    app = m.app

    @app.get("/api/livez")
    def live():
        return {"status": "ok"}

    @app.get("/api/ready")
    def ready():
        ok = check_cache(m.cache)["ok"]
        try:
            with m.db.connect() as c:
                if c.dialect.name == "postgresql":
                    c.exec_driver_sql("SELECT raw_events FROM rollup_state LIMIT 0")
                    c.exec_driver_sql("SELECT oid FROM stix_objects LIMIT 0")
                else:
                    c.execute(sa.select(rollup.state.c.events).limit(0))
        except sa.exc.SQLAlchemyError:
            ok = False
        return Response(
            json.dumps({"ready": ok}),
            status_code=200 if ok else 503,
            media_type="application/json",
        )

    @app.get("/api/health")
    def liveness():
        db, cache = check_db(m.db), check_cache(m.cache)
        ok = db["ok"] and cache["ok"]
        return Response(
            json.dumps(
                dict(
                    status="ok" if ok else "down", database=db["ok"], cache=cache["ok"]
                )
            ),
            status_code=200 if ok else 503,
            media_type="application/json",
        )

    @app.get("/api/health/details")
    def details():
        data = health(m)
        data["requests"] = metrics.snapshot()
        return data

    @app.get("/api/metrics")
    def prometheus():
        from .metrics import render

        return Response(
            render(m, health(m), metrics.snapshot()),
            media_type="text/plain; version=0.0.4",
        )

    @app.post("/api/batches/{bid}/retry")
    def retry(bid: str, req: Request):
        with m.db.begin() as c:
            m.lock_admin(c, req)
            done = c.execute(
                batches.update()
                .where(batches.c.id == bid, batches.c.state == "failed")
                .values(state="queued", attempts=0, due=datetime.now(timezone.utc))
            ).rowcount
            if not done:
                raise HTTPException(404, "Başarısız iş bulunamadı")
            req.state.target = bid
            m.record(c, req, 200)
        req.state.logged = True
        return {"ok": True}

    @app.get("/api/soc/overview")
    def overview(range: Literal["1h", "24h", "7d", "30d"] = "24h"):
        span, unit, step = RANGES[range]
        now = datetime.now(timezone.utc)
        since = now - span
        detected = sa.func.coalesce(alerts.c.detected_at, alerts.c.occurred_at)
        auto = alerts.c.rule != "manual_report"
        top = cases.c.parent.is_(None)
        with m.db.connect() as c:
            if c.dialect.name == "postgresql":
                # Freshness, the partial hour and summaries share one snapshot.
                c.execution_options(isolation_level="REPEATABLE READ")
            # Event figures come from the hourly rollups while they account
            # for every stored event; otherwise (or for the 1h range, which
            # needs 5-minute buckets) from raw events. Results are identical.
            fresh = rollup.freshness(c)
            use_rollup = fresh["fresh"] and unit != "minute"
            figs = rollup.figures(c, since, now, unit, use_rollup)
            events, ips, auth = figs["events"], figs["ips"], figs["auth"]
            sev = {}
            status = {}
            critical_open = unassigned = 0
            for state, n, critical, free in c.execute(
                sa.select(
                    cases.c.status,
                    sa.func.count(),
                    sa.func.count().filter(cases.c.severity == "Kritik"),
                    sa.func.count().filter(cases.c.owner.is_(None)),
                )
                .where(top)
                .group_by(cases.c.status)
            ):
                status[state] = n
                if state is not None and state not in TERMINAL:
                    critical_open += critical
                    unassigned += free
            # Trends
            slot_list, delta = slots(now, span, unit, step)
            index = {t: i for i, t in enumerate(slot_list)}
            trend = [
                dict(
                    t=t,
                    Kritik=0,
                    Yüksek=0,
                    Orta=0,
                    Düşük=0,
                    risk_max=0,
                    risk_sum=0,
                    n=0,
                    failures=0,
                    successes=0,
                    events=0,
                )
                for t in slot_list
            ]

            def put(t, fn):
                i = index.get(fold(t, unit, step))
                if i is not None:
                    fn(trend[i])

            bk = bucket(c, detected, unit)
            for t, s, n, rmax, rsum in c.execute(
                sa.select(
                    bk,
                    alerts.c.severity,
                    sa.func.count(),
                    sa.func.max(sa.func.coalesce(alerts.c.risk_score, alerts.c.score)),
                    sa.func.sum(sa.func.coalesce(alerts.c.risk_score, alerts.c.score)),
                )
                .where(detected >= since, auto)
                .group_by(bk, alerts.c.severity)
            ):
                sev[s] = sev.get(s, 0) + n

                def add(x, s=s, n=n, rmax=rmax, rsum=rsum):
                    x[s] = x.get(s, 0) + n
                    x["n"] += n
                    x["risk_max"] = max(x["risk_max"], rmax or 0)
                    x["risk_sum"] += rsum or 0

                put(t, add)
            for t, outcome, action, n in figs["trend"]:

                def add_e(x, outcome=outcome, action=action in AUTH, n=n):
                    x["events"] += n
                    if action and outcome == "failure":
                        x["failures"] += n
                    elif action and outcome == "success":
                        x["successes"] += n

                put(t, add_e)
            for x in trend:
                x["risk_avg"] = round(x.pop("risk_sum") / x["n"], 1) if x["n"] else 0
            targets = dict(
                accounts=figs["top"]["account"],
                hosts=figs["top"]["host"],
                sources=[
                    dict(name=k, count=n, risk=rk)
                    for k, n, rk in c.execute(
                        sa.select(
                            alerts.c.group_key,
                            sa.func.count(),
                            sa.func.max(
                                sa.func.coalesce(alerts.c.risk_score, alerts.c.score)
                            ),
                        )
                        .where(detected >= since, alerts.c.dimension == "src_ip")
                        .group_by(alerts.c.group_key)
                        .order_by(sa.func.count().desc())
                        .limit(6)
                    )
                ],
            )
            perf = []
            for rule, n, conf, dup, tp, fp in c.execute(
                sa.select(
                    alerts.c.rule,
                    sa.func.count(),
                    sa.func.avg(alerts.c.confidence),
                    sa.func.sum(sa.func.coalesce(alerts.c.duplicates, 0)),
                    sa.func.sum(
                        sa.case((cases.c.verdict == "true_positive", 1), else_=0)
                    ),
                    sa.func.sum(
                        sa.case(
                            (cases.c.verdict.in_(["false_positive", "benign"]), 1),
                            else_=0,
                        )
                    ),
                )
                .select_from(alerts.join(cases, cases.c.id == alerts.c.id))
                .where(detected >= since, auto)
                .group_by(alerts.c.rule)
                .order_by(sa.func.count().desc())
            ):
                perf.append(
                    dict(
                        rule=rule,
                        title=describe(rule)["title"],
                        alerts=n,
                        avg_confidence=round(float(conf or 0), 1),
                        suppressed=int(dup or 0),
                        true_positive=int(tp or 0),
                        false_positive=int(fp or 0),
                    )
                )
            lat = c.execute(
                sa.select(batches.c.received, batches.c.processed, batches.c.total)
                .where(batches.c.processed.is_not(None), batches.c.received >= since)
                .order_by(batches.c.received.desc())
                .limit(5000)
            ).all()
            delays = sorted((aware(p) - aware(rv)).total_seconds() for rv, p, _ in lat)
            pipeline = dict(
                batches=len(lat),
                lines=sum(t or 0 for *_, t in lat),
                latency_avg_s=round(sum(delays) / len(delays), 3) if delays else None,
                latency_p95_s=round(
                    delays[min(len(delays) - 1, int(0.95 * len(delays)))], 3
                )
                if delays
                else None,
                # Parsed lines of batches received in the last hour (a failed
                # batch stores no events; error lines are not events).
                events_last_hour=int(
                    c.scalar(
                        sa.select(sa.func.sum(b.c.total - b.c.errors)).where(
                            b.c.received >= now - timedelta(hours=1),
                            b.c.state == "done",
                        )
                    )
                    or 0
                ),
            )
            closed = c.execute(
                sa.select(
                    cases.c.closed_at,
                    sa.func.coalesce(alerts.c.detected_at, cases.c.first_seen),
                    cases.c.verdict,
                )
                .select_from(cases.join(alerts, alerts.c.id == cases.c.id))
                .where(top, cases.c.closed_at >= since)
            ).all()
            ttr = [
                (aware(x) - aware(d)).total_seconds() / 3600
                for x, d, _ in closed
                if x and d
            ]
            opened = (
                c.scalar(
                    sa.select(sa.func.count())
                    .select_from(cases.join(alerts, alerts.c.id == cases.c.id))
                    .where(top, detected >= since)
                )
                or 0
            )
            recent = []
            for row in c.execute(
                sa.select(alerts, cases.c.status, cases.c.parent, cases.c.last_seen)
                .join(cases, cases.c.id == alerts.c.id)
                .where(auto)
                .order_by(alerts.c.id.desc())
                .limit(10)
            ):
                d = plain(row)
                d.update(
                    title=describe(d["rule"])["title"], risk_now=risk_now(d)["score"]
                )
                for k in ("risk", "context"):
                    d.pop(k, None)
                recent.append(d)
            feed = [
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
                        b.c.kind,
                    )
                    .select_from(e.join(r).join(b))
                    .order_by(e.c.raw_id.desc())
                    .limit(25)
                )
            ]
            pending = (
                c.scalar(
                    sa.select(sa.func.count()).where(
                        actions.c.status == "pending_approval"
                    )
                )
                or 0
            )
        return dict(
            range=range,
            generated_at=now,
            counters=dict(
                events=events,
                unique_sources=ips,
                alerts=sum(sev.values()),
                critical_open=critical_open,
                active_incidents=sum(n for s, n in status.items() if s not in TERMINAL),
                unassigned=unassigned,
                failed_logins=int(auth.get("failure") or 0),
                successful_logins=int(auth.get("success") or 0),
                pending_approvals=pending,
            ),
            severity=sev,
            incident_status=status,
            trend=trend,
            bucket=unit if unit != "minute" else f"{step}min",
            targets=targets,
            detection=perf,
            pipeline=pipeline,
            resolution=dict(
                opened=opened,
                resolved=len(closed),
                mttr_hours=round(sum(ttr) / len(ttr), 2) if ttr else None,
                false_positive=sum(
                    1 for *_, v in closed if v in ("false_positive", "benign")
                ),
            ),
            recent=recent,
            feed=feed,
            health=health(m),
            aggregation=dict(
                source="rollup" if use_rollup else "raw",
                fresh=fresh["fresh"],
                events=fresh["events"],
                counted=fresh["counted"],
                updated_at=fresh["updated_at"],
            ),
        )

    @app.get("/api/alerts/export")
    def export_alerts(
        format: Literal["csv", "json"] = "csv",
        start: datetime | None = None,
        end: datetime | None = None,
        rule: str | None = Query(None, max_length=50),
    ):
        if any(t and not t.tzinfo for t in (start, end)):
            raise HTTPException(422, "Saat dilimli tarih aralığı gerekli")
        q = (
            sa.select(alerts, cases.c.status, cases.c.parent)
            .join(cases, cases.c.id == alerts.c.id)
            .where(alerts.c.rule != "manual_report")
        )
        if start:
            q = q.where(alerts.c.occurred_at >= start)
        if end:
            q = q.where(alerts.c.occurred_at <= end)
        if rule:
            q = q.where(alerts.c.rule == rule)
        with m.db.connect() as c:
            rows = [
                plain(x) for x in c.execute(q.order_by(alerts.c.id.desc()).limit(10001))
            ]
        if len(rows) > 10000:
            raise HTTPException(422, "10.000 kayıt sınırı aşıldı. Aralığı daraltın.")
        for x in rows:
            x.update(describe(x["rule"]))
            x["risk_now"] = risk_now(x)["score"]
        headers = {
            "Content-Disposition": f'attachment; filename="CyberShield-alerts.{format}"'
        }
        if format == "json":
            return Response(
                json.dumps(rows, default=str, ensure_ascii=False),
                media_type="application/json",
                headers=headers,
            )
        cols = [
            "id",
            "rule",
            "title",
            "category",
            "severity",
            "score",
            "risk_score",
            "risk_now",
            "confidence",
            "dimension",
            "group_key",
            "observed",
            "threshold",
            "occurred_at",
            "detected_at",
            "status",
            "parent",
            "duplicates",
        ]
        return Response(
            csv_bytes([cols] + [[x.get(k) for k in cols] for x in rows]),
            media_type="text/csv",
            headers=headers,
        )

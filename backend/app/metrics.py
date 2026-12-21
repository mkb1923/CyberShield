"""Prometheus metrics shared by every process (V10).

* HTTP request counters and a latency histogram live in Redis, so several API
  processes add up instead of each reporting only its own traffic.
* Worker counters travel in each worker's heartbeat (cumulative since that
  process started) and are summed across instances at scrape time.
* Queue depth, ingestion rate, detector output and rollup freshness are read
  from the database when Prometheus scrapes.

Labels are deliberately low-cardinality and carry no tenant or personal data:
route templates (never raw paths), status classes, batch states, built-in rule
names (custom rules are folded into ``rule="custom"``) and service types.
"""

import hmac
import logging
import os
import time
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

BUCKETS = (5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000)
log = logging.getLogger("cybershield.metrics")


def record(cache, route, status, ms):
    """Adds one request to the shared counters; never fails the request."""
    try:
        le = next((b for b in BUCKETS if ms <= b), "+Inf")
        p = cache.pipeline(transaction=False)
        p.hincrby("cs:m:req", f"{route}|{status // 100}xx", 1)
        p.hincrbyfloat("cs:m:ms", route, round(ms, 3))
        p.hincrby("cs:m:h", str(le), 1)
        p.execute()
    except Exception:
        pass


def token():
    path = os.getenv("CS_METRICS_TOKEN_FILE", "")
    value = os.getenv("CS_METRICS_TOKEN", "")
    if path and os.path.isfile(path):
        with open(path) as f:
            value = f.read().strip()
    return value if len(value) >= 32 else ""


def scraper(header):
    """True for ``Authorization: Bearer <CS_METRICS_TOKEN>`` (≥32 chars)."""
    expected = token()
    sent = header.removeprefix("Bearer ") if header.startswith("Bearer ") else ""
    return bool(expected) and hmac.compare_digest(sent.encode(), expected.encode())


def _esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


class Out:
    def __init__(self):
        self.lines = []
        self.seen = set()

    def add(self, name, value, help_="", kind="gauge", **labels):
        if name not in self.seen:
            self.seen.add(name)
            self.lines.append(f"# HELP {name} {help_ or name}")
            self.lines.append(f"# TYPE {name} {kind}")
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
        val = value if value is not None else "NaN"
        self.lines.append(f"{name}{{{lab}}} {val}" if lab else f"{name} {val}")

    def text(self):
        return "\n".join(self.lines) + "\n"


def http_metrics(out, cache):
    try:
        req = cache.hgetall("cs:m:req")
        ms = cache.hgetall("cs:m:ms")
        hist = cache.hgetall("cs:m:h")
    except Exception:
        out.add("cybershield_metrics_store_up", 0, "Shared metric store reachable")
        return
    out.add("cybershield_metrics_store_up", 1, "Shared metric store reachable")
    for key, n in sorted(req.items()):
        route, _, code = key.decode().rpartition("|")
        out.add(
            "cybershield_http_requests_total",
            int(n),
            "HTTP requests by route template and status class (all API processes)",
            "counter",
            route=route,
            status=code,
        )
    for route, total in sorted(ms.items()):
        out.add(
            "cybershield_http_request_duration_ms_sum",
            round(float(total), 1),
            "Total request time per route template",
            "counter",
            route=route.decode(),
        )
    counts = {k.decode(): int(v) for k, v in hist.items()}
    running = 0
    for b in [*BUCKETS, "+Inf"]:
        running += counts.get(str(b), 0)
        out.add(
            "cybershield_http_request_duration_ms_bucket",
            running,
            "Request latency histogram (milliseconds, all routes)",
            "histogram",
            le=b,
        )
    out.add("cybershield_http_request_duration_ms_count", running, kind="histogram")


def worker_metrics(out, c, now):
    from .schema_v8 import heartbeats

    rows = c.execute(sa.select(heartbeats)).all()
    totals = dict(processed=0, failed=0, retried=0, recovered=0)
    sums = dict(events=0, line_errors=0, busy_ms=0)
    live = 0
    ages = {}
    for row in rows:
        kind = "worker" if row.service.startswith("worker") else row.service
        at = row.at if row.at.tzinfo else row.at.replace(tzinfo=timezone.utc)
        age = (now - at).total_seconds()
        ages[kind] = min(ages.get(kind, age), age)
        detail = row.detail or {}
        if kind == "worker":
            live += age < 60 and not detail.get("stopped")
            for k in totals:
                totals[k] += int(detail.get(k) or 0)
            for k in sums:
                sums[k] += float(detail.get(k) or 0)
    out.add("cybershield_worker_instances", live, "Workers with a heartbeat < 60 s")
    for kind, age in sorted(ages.items()):
        out.add(
            "cybershield_heartbeat_age_seconds",
            round(age, 1),
            "Seconds since the freshest heartbeat of each service type",
            service=kind,
        )
    for k, v in totals.items():
        out.add(
            "cybershield_worker_batches_total",
            v,
            "Batches handled by live and stopped workers since they started",
            "counter",
            result=k,
        )
    out.add(
        "cybershield_worker_events_total",
        int(sums["events"]),
        kind="counter",
        help_="Events stored by workers",
    )
    out.add(
        "cybershield_worker_line_errors_total",
        int(sums["line_errors"]),
        kind="counter",
        help_="Rejected input lines",
    )
    out.add(
        "cybershield_worker_busy_seconds_total",
        round(sums["busy_ms"] / 1000, 3),
        kind="counter",
        help_="Time spent processing batches",
    )


def data_metrics(out, c, now):
    from . import rollup
    from .catalog import RULES
    from .schema_v3 import b, e, r
    from .schema_v4 import alerts
    from .schema_v10 import batches

    for state, n in c.execute(
        sa.select(b.c.state, sa.func.count()).group_by(b.c.state)
    ).all():
        out.add(
            "cybershield_queue_batches",
            n,
            "Ingestion batches by state (failed = dead letter)",
            state=state,
        )
    depth, first = c.execute(
        sa.select(
            sa.func.count().filter(b.c.state == "queued"), sa.func.min(b.c.received)
        ).where(b.c.state.in_(("queued", "processing")))
    ).one()
    if first is not None and first.tzinfo is None:
        first = first.replace(tzinfo=timezone.utc)
    out.add("cybershield_queue_depth", depth, "Batches waiting to be claimed")
    out.add(
        "cybershield_ingest_lag_seconds",
        max(0, (now - first).total_seconds()) if first else 0,
        "Seconds since receipt of oldest uncompleted nonfailed batch",
    )
    oldest = c.scalar(sa.select(sa.func.min(b.c.received)).where(b.c.state == "queued"))
    if oldest is not None and oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=timezone.utc)
    out.add(
        "cybershield_queue_oldest_seconds",
        round((now - oldest).total_seconds(), 1) if oldest else 0,
        "Age of the oldest queued batch",
    )
    out.add(
        "cybershield_queue_lease_expired",
        c.scalar(
            sa.select(sa.func.count()).where(
                batches.c.state == "processing", batches.c.lease_until < now
            )
        )
        or 0,
        "Processing batches whose lease has expired (awaiting recovery)",
    )
    hour = now - timedelta(hours=1)
    out.add(
        "cybershield_ingest_lines_last_hour",
        c.scalar(
            sa.select(sa.func.coalesce(sa.func.sum(b.c.total), 0)).where(
                b.c.received >= hour
            )
        ),
        "Input lines received in the last hour",
    )
    out.add(
        "cybershield_ingest_line_errors_last_hour",
        c.scalar(
            sa.select(sa.func.count())
            .select_from(r.join(b, r.c.batch == b.c.id))
            .where(b.c.received >= hour, r.c.error.is_not(None))
        ),
        "Rejected input lines in batches received in the last hour",
    )
    builtin = set(RULES)
    per_rule = {}
    for rule, n in c.execute(
        sa.select(alerts.c.rule, sa.func.count())
        .where(alerts.c.occurred_at >= now - timedelta(hours=24))
        .group_by(alerts.c.rule)
    ).all():
        key = rule if rule in builtin else "custom"
        per_rule[key] = per_rule.get(key, 0) + n
    for rule, n in sorted(per_rule.items()):
        out.add(
            "cybershield_alerts_last_24h",
            n,
            "Alerts by detector whose evidence is from the last 24 h",
            rule=rule,
        )
    if c.dialect.name == "postgresql":
        raw_count = sa.literal_column("raw_events")
        stale = c.scalar(
            sa.select(sa.func.count())
            .select_from(rollup.state)
            .where(raw_count.is_distinct_from(rollup.state.c.events))
        )
    else:
        org = sa.literal_column("events.org_id")
        raw = dict(
            c.execute(
                sa.select(org, sa.func.count()).select_from(e).group_by(org)
            ).all()
        )
        counted = dict(
            c.execute(sa.select(rollup.state.c.org_id, rollup.state.c.events)).all()
        )
        stale = sum(
            1 for k in set(raw) | set(counted) if raw.get(k, 0) != counted.get(k, 0)
        )
    out.add(
        "cybershield_rollup_stale_orgs",
        stale,
        "Organizations whose rollups do not match the raw events (raw fallback in use)",
    )
    updated = c.scalar(sa.select(sa.func.min(rollup.state.c.updated_at)))
    if updated is not None and updated.tzinfo is None:
        updated = updated.replace(tzinfo=timezone.utc)
    out.add(
        "cybershield_rollup_age_seconds",
        max(0, (now - updated).total_seconds()) if updated else 0,
        "Seconds since oldest rollup update, zero when empty",
    )
    out.add(
        "cybershield_rollup_oldest_update_seconds",
        round((now - updated).total_seconds(), 1) if updated else None,
        "Seconds since the least recently updated organization's rollup",
    )


def render(m, h, snapshot):
    """Full exposition text; ``h`` is soc.health(m), ``snapshot`` is the
    in-process request window (kept for the V9 metric names)."""
    now = datetime.now(timezone.utc)
    out = Out()
    out.add(
        "cybershield_up",
        1 if h["status"] != "down" else 0,
        "Database and cache reachable",
    )
    out.add("cybershield_db_up", int(bool(h["database"].get("ok"))))
    out.add("cybershield_db_latency_ms", h["database"].get("ms", -1))
    out.add("cybershield_cache_up", int(bool(h.get("cache", {}).get("ok"))))
    out.add("cybershield_cache_latency_ms", h.get("cache", {}).get("ms", -1))
    for state in ("queued", "failed"):
        out.add(
            "cybershield_queue_batches_legacy",
            h["queue"].get(state, 0),
            "V9 name kept for dashboards: queued/failed batches",
            state=state,
        )
    out.add(
        "cybershield_requests_total",
        snapshot["lifetime_requests"],
        kind="counter",
        help_="Requests served by this API process",
    )
    out.add(
        "cybershield_request_errors_total",
        snapshot["lifetime_errors"],
        kind="counter",
        help_="5xx responses of this API process",
    )
    out.add(
        "cybershield_request_p95_ms",
        snapshot["p95_ms"] if snapshot["p95_ms"] is not None else -1,
        help_="p95 latency of this API process, last 5 minutes",
    )
    for name, svc in h["services"].items():
        out.add("cybershield_service_up", 1 if svc["ok"] else 0, service=name)
    started = time.perf_counter()
    try:
        with m.db.connect() as c:
            worker_metrics(out, c, now)
            data_metrics(out, c, now)
    except Exception as exc:
        log.warning("metric query failed", extra=dict(error=type(exc).__name__))
        out.add("cybershield_metrics_query_ok", 0)
    else:
        out.add("cybershield_metrics_query_ok", 1)
    out.add(
        "cybershield_metrics_query_ms",
        round((time.perf_counter() - started) * 1000, 1),
        "Time spent collecting database metrics for this scrape",
    )
    http_metrics(out, m.cache)
    return out.text()

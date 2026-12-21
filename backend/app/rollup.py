"""Tenant-scoped incremental event rollups for the SOC dashboard (V10).

Hourly aggregates are written in the same transaction that inserts a batch's
events, so a committed batch is always counted exactly once (a retried or
rolled-back batch never double counts). Late events land in their own
(older) hour. ``rollup_state.events`` counts the events folded in; the
dashboard uses rollups only while that equals ``count(*)`` of the
organization's events (tracked transactionally on PostgreSQL), otherwise it falls back to raw queries and says so.
Retention deletes and anything that inserts events outside the worker make
the state stale until ``rebuild`` runs (the worker does this after cleanup;
``python -m app.maintenance rollup-rebuild`` does it by hand).

Exactness: figures for a range combine full hours from the rollups with a
raw query for the partial first hour, so results equal the raw queries.
Alert and incident figures stay on their (small) tables.
"""

from collections import Counter
from heapq import nsmallest
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as lite_insert

from .db import insert_rows
from .schema_v3 import b, e, r
from .tenancy import ORG
from .util import aware

meta = sa.MetaData()
C = sa.Column
T = sa.DateTime(timezone=True)
S = sa.String
AUTH = ("login", "4624", "4625")


def org_col():
    return C("org_id", sa.Integer, primary_key=True, server_default="1")


events_h = sa.Table(
    "event_rollup",
    meta,
    org_col(),
    C("hour", T, primary_key=True),
    C("action", S(100), primary_key=True),
    C("outcome", S(30), primary_key=True),
    C("kind", S(30), primary_key=True),
    C("n", sa.BigInteger, nullable=False),
    # Extra attempts represented by Linux "message repeated N times" lines.
    C("extra", sa.BigInteger, nullable=False, server_default="0"),
)
ips_h = sa.Table(
    "ip_rollup",
    meta,
    org_col(),
    C("hour", T, primary_key=True),
    C("ip", S(64), primary_key=True),
    C("n", sa.BigInteger, nullable=False),
)
entities_h = sa.Table(
    "entity_rollup",
    meta,
    org_col(),
    C("hour", T, primary_key=True),
    C("dim", S(10), primary_key=True),
    C("name", S(255), primary_key=True),
    C("failures", sa.BigInteger, nullable=False),
)
state = sa.Table(
    "rollup_state",
    meta,
    C("org_id", sa.Integer, primary_key=True, server_default="1"),
    C("events", sa.BigInteger, nullable=False, server_default="0"),
    C("updated_at", T),
    C("rebuilt_at", T),
)
TABLES = ["event_rollup", "ip_rollup", "entity_rollup", "rollup_state"]


def hour_of(t):
    return aware(t).astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)


def ceil_hour(t):
    h = hour_of(t)
    return h if h == aware(t) else h + timedelta(hours=1)


def _upsert(c, table, rows, keys, adds):
    if not rows:
        return
    ins = (pg_insert if c.dialect.name == "postgresql" else lite_insert)(table)
    insert_rows(
        c,
        ins.on_conflict_do_update(
            index_elements=keys,
            set_={k: table.c[k] + ins.excluded[k] for k in adds},
        ),
        rows,
    )


def _extra(kind, attrs):
    if kind != "linux" or not isinstance(attrs, dict):
        return 0
    n = attrs.get("attempts")
    return n - 1 if isinstance(n, int) and n > 1 else 0


def apply(c, kind, events):
    """Fold newly inserted events (dicts as inserted) into the rollups."""
    if not events:
        return
    org = ORG.get()
    ev, extra, ips, ent = Counter(), Counter(), Counter(), Counter()
    for x in events:
        h = hour_of(x["occurred_at"])
        key = (h, x.get("action") or "", x.get("outcome") or "", kind)
        ev[key] += 1
        extra[key] += _extra(kind, x.get("attributes"))
        if x.get("src_ip"):
            ips[(h, str(x["src_ip"]))] += 1
        if x.get("outcome") == "failure":
            for dim in ("account", "host"):
                if x.get(dim):
                    ent[(h, dim, str(x[dim])[:255])] += 1
    _write(c, org, ev, extra, ips, ent, len(events))


def _write(c, org, ev, extra, ips, ent, total):
    _upsert(
        c,
        events_h,
        [
            dict(
                org_id=org,
                hour=h,
                action=a,
                outcome=o,
                kind=k,
                n=n,
                extra=extra[(h, a, o, k)],
            )
            for (h, a, o, k), n in ev.items()
        ],
        ["org_id", "hour", "action", "outcome", "kind"],
        ["n", "extra"],
    )
    _upsert(
        c,
        ips_h,
        [dict(org_id=org, hour=h, ip=ip, n=n) for (h, ip), n in ips.items()],
        ["org_id", "hour", "ip"],
        ["n"],
    )
    _upsert(
        c,
        entities_h,
        [
            dict(org_id=org, hour=h, dim=d, name=nm, failures=n)
            for (h, d, nm), n in ent.items()
        ],
        ["org_id", "hour", "dim", "name"],
        ["failures"],
    )
    now = datetime.now(timezone.utc)
    ins = (pg_insert if c.dialect.name == "postgresql" else lite_insert)(state)
    c.execute(
        ins.values(org_id=org, events=total, updated_at=now).on_conflict_do_update(
            index_elements=["org_id"],
            set_=dict(events=state.c.events + ins.excluded.events, updated_at=now),
        )
    )


def lock_org(c, org):
    """Serialize raw writes and rebuilds before touching any summary rows."""
    if c.dialect.name == "postgresql":
        c.exec_driver_sql("SELECT pg_advisory_xact_lock(7311, %s)", (int(org),))


def rebuild(c, org=None):
    """Recompute one organization's rollups from raw events.

    Filters by organization explicitly as well, because maintenance runs as
    the database owner, which PostgreSQL superusers exempt from RLS."""
    org = org or ORG.get()
    lock_org(c, org)
    for t in (events_h, ips_h, entities_h, state):
        c.execute(t.delete().where(t.c.org_id == org))
    ev, extra, ips, ent = Counter(), Counter(), Counter(), Counter()
    total = 0
    q = (
        sa.select(
            e.c.occurred_at,
            e.c.action,
            e.c.outcome,
            e.c.src_ip,
            e.c.account,
            e.c.host,
            e.c.attributes,
            b.c.kind,
        )
        .select_from(e.join(r).join(b))
        .where(sa.literal_column("events.org_id") == org)
        .execution_options(yield_per=5000)
    )
    for x in c.execute(q).mappings():
        total += 1
        h = hour_of(x["occurred_at"])
        key = (h, x["action"] or "", x["outcome"] or "", x["kind"])
        ev[key] += 1
        extra[key] += _extra(x["kind"], x["attributes"])
        if x["src_ip"]:
            ips[(h, str(x["src_ip"]))] += 1
        if x["outcome"] == "failure":
            for dim in ("account", "host"):
                if x[dim]:
                    ent[(h, dim, str(x[dim])[:255])] += 1
    _write(c, org, ev, extra, ips, ent, total)
    c.execute(
        state.update()
        .where(state.c.org_id == org)
        .values(rebuilt_at=datetime.now(timezone.utc))
    )
    return total


def freshness(c):
    """Rollups are usable only when they account for every stored event."""
    pg = c.dialect.name == "postgresql"
    cols = [state.c.events, state.c.updated_at, state.c.rebuilt_at]
    if pg:
        cols.append(sa.literal_column("raw_events"))
    counted = c.execute(sa.select(*cols)).first()
    valid = counted is not None and (not pg or counted.raw_events is not None)
    raw = (
        counted.raw_events
        if pg and valid
        else c.scalar(sa.select(sa.func.count()).select_from(e))
    )
    return dict(
        fresh=valid and counted.events == raw,
        events=raw,
        counted=counted.events if counted else 0,
        updated_at=counted.updated_at if counted else None,
        rebuilt_at=counted.rebuilt_at if counted else None,
    )


def figures(c, since, now, unit, use_rollup):
    """Event figures for the dashboard; identical results from either path."""
    cut = ceil_hour(since)
    start = hour_of(since)
    # Include the first hourly summary and remove its prefix when that
    # requires fewer raw minutes. Trend buckets always start at cut.
    subtract = use_rollup and since - start < cut - since
    full_start = start if subtract else cut
    sign = -1 if subtract else 1
    if not use_rollup:
        raw_part = e.c.occurred_at >= since
    elif subtract:
        raw_part = sa.and_(e.c.occurred_at >= start, e.c.occurred_at < since)
    else:
        raw_part = sa.and_(e.c.occurred_at >= since, e.c.occurred_at < cut)
    is_auth = e.c.action.in_(AUTH)
    events, failed, succeeded = c.execute(
        sa.select(
            sa.func.count(),
            sa.func.count().filter(is_auth, e.c.outcome == "failure"),
            sa.func.count().filter(is_auth, e.c.outcome == "success"),
        ).where(raw_part)
    ).one()
    auth = {"failure": failed, "success": succeeded}
    repeated = e.c.attributes["attempts"].as_integer()
    for outcome, add in c.execute(
        sa.select(e.c.outcome, sa.func.sum(repeated - 1))
        .select_from(e.join(r).join(b))
        .where(raw_part, is_auth, b.c.kind == "linux", repeated > 1)
        .group_by(e.c.outcome)
    ):
        auth[outcome] = auth.get(outcome, 0) + int(add or 0)
    raw_ips = sa.select(e.c.src_ip.label("ip")).where(raw_part, e.c.src_ip.is_not(None))
    fail_raw = {}
    for dim, col in (("account", e.c.account), ("host", e.c.host)):
        # Match the stored entity key when removing the first-hour prefix.
        key = sa.func.substr(col, 1, 255) if subtract else col
        rows = c.execute(
            sa.select(key, sa.func.count() * sign)
            .where(raw_part, e.c.outcome == "failure", col.is_not(None))
            .group_by(key)
        )
        fail_raw[dim] = Counter(dict(rows.all()))
    trend = []
    if use_rollup:
        full = events_h.c.hour >= full_start
        n, fl, sc = c.execute(
            sa.select(
                sa.func.coalesce(sa.func.sum(events_h.c.n), 0),
                sa.func.coalesce(
                    sa.func.sum(events_h.c.n + events_h.c.extra).filter(
                        events_h.c.action.in_(AUTH), events_h.c.outcome == "failure"
                    ),
                    0,
                ),
                sa.func.coalesce(
                    sa.func.sum(events_h.c.n + events_h.c.extra).filter(
                        events_h.c.action.in_(AUTH), events_h.c.outcome == "success"
                    ),
                    0,
                ),
            ).where(full)
        ).one()
        events = sign * events + int(n)
        auth["failure"] = sign * auth.get("failure", 0) + int(fl)
        auth["success"] = sign * auth.get("success", 0) + int(sc)
        # Compare native INETs on PostgreSQL. Casting a raw address to
        # varchar adds /32 or /128, unlike the rollup's plain host string.
        summary_ip = ips_h.c.ip
        if c.dialect.name == "postgresql":
            summary_ip = sa.cast(summary_ip, sa.dialects.postgresql.INET)
        if subtract:
            prefix = raw_ips.subquery()
            source_counts = sa.union_all(
                sa.select(summary_ip.label("ip"), ips_h.c.n).where(
                    ips_h.c.hour >= start
                ),
                sa.select(prefix.c.ip, sa.literal(-1)),
            ).subquery()
            distinct_ips = (
                sa.select(source_counts.c.ip)
                .group_by(source_counts.c.ip)
                .having(sa.func.sum(source_counts.c.n) > 0)
                .subquery()
            )
        else:
            distinct_ips = sa.union(
                sa.select(summary_ip).where(ips_h.c.hour >= cut), raw_ips
            ).subquery()
        ips = c.scalar(sa.select(sa.func.count()).select_from(distinct_ips))
        for dim, name, n in c.execute(
            sa.select(
                entities_h.c.dim, entities_h.c.name, sa.func.sum(entities_h.c.failures)
            )
            .where(
                entities_h.c.hour >= full_start, entities_h.c.dim.in_(tuple(fail_raw))
            )
            .group_by(entities_h.c.dim, entities_h.c.name)
        ):
            fail_raw[dim][name] += int(n)
        for h, outcome, action, n in c.execute(
            sa.select(
                events_h.c.hour,
                events_h.c.outcome,
                events_h.c.action,
                sa.func.sum(events_h.c.n),
            )
            .where(events_h.c.hour >= cut)
            .group_by(events_h.c.hour, events_h.c.outcome, events_h.c.action)
        ):
            h = aware(h) if not isinstance(h, str) else datetime.fromisoformat(h)
            if unit == "day":
                h = h.replace(hour=0)
            trend.append((h, outcome or None, action or None, int(n)))
    else:
        ips = c.scalar(
            sa.select(sa.func.count(sa.distinct(e.c.src_ip))).where(raw_part)
        )
        from .soc import bucket

        ek = bucket(c, e.c.occurred_at, unit)
        trend = [
            (t, o, a, n)
            for t, o, a, n in c.execute(
                sa.select(ek, e.c.outcome, e.c.action, sa.func.count())
                .where(raw_part)
                .group_by(ek, e.c.outcome, e.c.action)
            )
        ]
    top = {
        dim: [
            dict(name=k, count=v)
            for k, v in nsmallest(
                6,
                ((k, v) for k, v in cnt.items() if v > 0),
                key=lambda kv: (-kv[1], kv[0]),
            )
        ]
        for dim, cnt in fail_raw.items()
    }
    return dict(events=int(events), ips=int(ips or 0), auth=auth, trend=trend, top=top)


def compare(c, since, now, unit):
    """Accuracy check: rollup path against raw path for the same range."""
    a = figures(c, since, now, unit, True)
    b_ = figures(c, since, now, unit, False)

    first = ceil_hour(since)
    if unit == "day":
        first = first.replace(hour=0) + (
            timedelta(days=1) if first.hour else timedelta()
        )

    def norm(f):
        from .soc import as_time

        agg = Counter()
        for t, o, act, n in f["trend"]:
            t = as_time(t)
            if unit == "day":
                t = t.replace(hour=0, minute=0, second=0, microsecond=0)
            if t >= first:  # the dashboard shows whole buckets only
                agg[(t.isoformat(), o or "", act or "")] += n
        return dict(
            events=f["events"],
            ips=f["ips"],
            failures=int(f["auth"].get("failure") or 0),
            successes=int(f["auth"].get("success") or 0),
            trend=sorted(agg.items()),
            top=f["top"],
        )

    x, y = norm(a), norm(b_)
    return dict(equal=x == y, differences=[k for k in x if x[k] != y[k]])

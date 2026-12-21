"""Ingestion queue diagnostics (V10): backlog, leases, dead letters, workers.

Everything except the worker list is limited to the caller's organization by
row level security; worker heartbeats are global and carry no tenant data.
"""

from datetime import datetime, timedelta, timezone  # noqa: F401

import sqlalchemy as sa
from fastapi import Request

from .schema_v10 import batches
from .util import aware


def register(m):
    @m.app.get("/api/queue")
    def queue(req: Request):
        from .soc import health
        from .worker import LEASE, MAX_ATTEMPTS

        now = datetime.now(timezone.utc)
        with m.db.connect() as c:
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
            cols = (
                batches.c.id,
                batches.c.kind,
                batches.c.total,
                batches.c.attempts,
                batches.c.received,
                batches.c.due,
                batches.c.lease_owner,
                batches.c.lease_until,
                batches.c.started,
                batches.c.last_error,
                batches.c.state,
            )

            def items(state, order, n=50):
                return [
                    dict(x)
                    for x in c.execute(
                        sa.select(*cols)
                        .where(batches.c.state == state)
                        .order_by(order)
                        .limit(n)
                    ).mappings()
                ]

            processing = items("processing", batches.c.started)
            queued = items("queued", batches.c.received, 20)
            dead = items("failed", batches.c.received.desc())
            done_hour = c.scalar(
                sa.select(sa.func.coalesce(sa.func.sum(batches.c.total), 0)).where(
                    batches.c.state == "done",
                    batches.c.processed >= now - timedelta(hours=1),
                )
            )
        for x in processing:
            until = aware(x["lease_until"]) if x["lease_until"] else None
            x["lease_expired"] = bool(until and until < now)
        from .logs import QUEUE_LIMIT

        services = health(m)["services"]
        return dict(
            counts=dict(
                queued=counts.get("queued", 0),
                processing=counts.get("processing", 0),
                done=counts.get("done", 0),
                failed=counts.get("failed", 0),
            ),
            oldest_queued_seconds=round((now - aware(oldest)).total_seconds())
            if oldest
            else None,
            lines_last_hour=int(done_hour or 0),
            limit=QUEUE_LIMIT,
            lease_seconds=int(LEASE.total_seconds()),
            max_attempts=MAX_ATTEMPTS,
            processing=processing,
            queued=queued,
            dead_letter=dead,
            workers=services.get("worker", {}).get("workers", []),
        )


def register_rollups(m):
    from typing import Literal

    from . import rollup
    from .soc import RANGES

    @m.app.get("/api/rollups")
    def rollup_status(range: Literal["24h", "7d", "30d"] = "30d"):
        """Freshness plus an accuracy check of rollups against raw events."""
        span, unit, _ = RANGES[range]
        now = datetime.now(timezone.utc)
        with m.db.connect() as c:
            if c.dialect.name == "postgresql":
                c.execution_options(isolation_level="REPEATABLE READ")
            fresh = rollup.freshness(c)
            check = rollup.compare(c, now - span, now, unit) if fresh["fresh"] else None
        return dict(fresh, range=range, check=check)

    @m.app.post("/api/rollups/rebuild")
    def rollup_rebuild(req: Request):
        req.state.category = "operations"
        with m.db.begin() as c:
            n = rollup.rebuild(c)
        req.state.summary = f"Özet tablolar yeniden oluşturuldu ({n} olay)"
        return dict(events=n)

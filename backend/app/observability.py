"""Structured logging, request metrics and service heartbeats."""

import json
import logging
import os
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone

import sqlalchemy as sa

STARTED = time.time()


class JsonFormatter(logging.Formatter):
    FIELDS = (
        "request_id",
        "method",
        "route",
        "status",
        "ms",
        "actor",
        "batch",
        "events",
        "alerts",
        "service",
    )

    def format(self, record):
        data = dict(
            ts=datetime.fromtimestamp(record.created, timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            level=record.levelname,
            logger=record.name,
            msg=record.getMessage(),
        )
        for key in self.FIELDS:
            if hasattr(record, key):
                data[key] = getattr(record, key)
        if record.exc_info:
            data["exc"] = record.exc_info[0].__name__
        return json.dumps(data, ensure_ascii=False, default=str)


def setup_logging():
    root = logging.getLogger("cybershield")
    if getattr(root, "_configured", False):
        return root
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)
    root.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())
    root.propagate = False
    root._configured = True
    return root


class Metrics:
    """In-process rolling request metrics (per API process)."""

    def __init__(self, size=20000):
        self.items = deque(maxlen=size)
        self.lock = threading.Lock()
        self.total = 0
        self.errors = 0

    def add(self, route, status, ms):
        with self.lock:
            self.items.append((time.time(), route, status, ms))
            self.total += 1
            self.errors += status >= 500

    def snapshot(self, window=300):
        cutoff = time.time() - window
        with self.lock:
            rows = [x for x in self.items if x[0] >= cutoff]
            total, errors = self.total, self.errors
        times = sorted(x[3] for x in rows)

        def pct(p):
            if not times:
                return None
            return round(times[min(len(times) - 1, int(p * len(times)))], 1)

        routes = {}
        for _, route, status, ms in rows:
            r = routes.setdefault(route, [0, 0.0, 0])
            r[0] += 1
            r[1] += ms
            r[2] += status >= 500
        slow = sorted(
            (
                dict(route=k, count=v[0], avg_ms=round(v[1] / v[0], 1), errors=v[2])
                for k, v in routes.items()
            ),
            key=lambda x: -x["avg_ms"],
        )[:8]
        n = len(rows)
        return dict(
            window_seconds=window,
            requests=n,
            per_minute=round(n / (window / 60), 2),
            errors_5xx=sum(1 for x in rows if x[2] >= 500),
            client_errors=sum(1 for x in rows if 400 <= x[2] < 500),
            error_rate=round(sum(1 for x in rows if x[2] >= 500) / n, 4) if n else 0.0,
            p50_ms=pct(0.5),
            p95_ms=pct(0.95),
            p99_ms=pct(0.99),
            slowest=slow,
            lifetime_requests=total,
            lifetime_errors=errors,
        )


metrics = Metrics()


def heartbeat(db, service, detail):
    from .schema_v8 import heartbeats

    now = datetime.now(timezone.utc)
    try:
        with db.begin() as c:
            if not c.execute(
                heartbeats.update()
                .where(heartbeats.c.service == service)
                .values(at=now, detail=detail)
            ).rowcount:
                c.execute(
                    heartbeats.insert().values(service=service, at=now, detail=detail)
                )
    except Exception:
        logging.getLogger("cybershield.heartbeat").exception(
            "Heartbeat failed", extra=dict(service=service)
        )


def check_db(db):
    start = time.perf_counter()
    try:
        with db.connect() as c:
            c.execute(sa.text("SELECT 1"))
        return dict(ok=True, ms=round((time.perf_counter() - start) * 1000, 1))
    except Exception as exc:
        return dict(ok=False, error=type(exc).__name__)


def check_cache(cache):
    start = time.perf_counter()
    try:
        cache.ping()
        return dict(ok=True, ms=round((time.perf_counter() - start) * 1000, 1))
    except Exception as exc:
        return dict(ok=False, error=type(exc).__name__)

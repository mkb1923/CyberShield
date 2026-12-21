import logging
import os
import time
import signal
import threading
import redis
from .db import connect
from .insights import analyze_all
from .operations import publish
from .observability import heartbeat, setup_logging

log = logging.getLogger("cybershield.insights")

if __name__ == "__main__":
    setup_logging()
    db = connect()
    cache = redis.Redis(
        host=os.getenv("REDIS_HOST", "redis"),
        port=int(os.getenv("REDIS_PORT", "6379")),
        socket_timeout=1,
        socket_connect_timeout=1,
    )
    beat = 0
    delay = 1
    analysed = 0
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        try:
            busy = analyze_all(db)
            analysed += bool(busy)
            if time.monotonic() >= beat:
                heartbeat(db, "insights", dict(rounds=analysed))
                beat = time.monotonic() + 30
            delay = 1
            for org in busy:
                publish(cache, org)
            stop.wait(3)
        except Exception:
            log.exception(
                "Insights loop error; retrying", extra=dict(service="insights")
            )
            stop.wait(delay)
            delay = min(60, delay * 2)
    heartbeat(db, "insights", dict(rounds=analysed, stopped=True))
    cache.close()
    db.dispose()

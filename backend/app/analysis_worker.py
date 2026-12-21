import logging
import os
import time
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
    while True:
        try:
            busy = analyze_all(db)
            analysed += bool(busy)
            if time.monotonic() >= beat:
                heartbeat(db, "insights", dict(rounds=analysed))
                beat = time.monotonic() + 30
            delay = 1
            for org in busy:
                publish(cache, org)
            else:
                time.sleep(3)
        except Exception:
            log.exception(
                "Insights loop error; retrying", extra=dict(service="insights")
            )
            time.sleep(delay)
            delay = min(60, delay * 2)

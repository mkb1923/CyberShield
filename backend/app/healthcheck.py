"""Container healthcheck for background services.

Usage: python -m app.healthcheck <service> [max_age_seconds]

Exits 0 when the service wrote a heartbeat row within max_age_seconds
(default 60), 1 otherwise. Workers write heartbeats every 10-30 seconds.
"""

import socket
import sys
from datetime import datetime, timezone

import sqlalchemy as sa

from .db import connect
from .util import aware


def fresh(db, service, max_age):
    from .schema_v8 import heartbeats

    q = sa.select(heartbeats.c.at)
    if service == "worker":
        # Each worker process reports as worker:<host>:<pid>; check our host.
        q = q.where(
            sa.or_(
                heartbeats.c.service == "worker",  # pre-V10 single worker
                heartbeats.c.service.like(f"worker:{socket.gethostname()}:%"),
            )
        ).order_by(heartbeats.c.at.desc())
    else:
        q = q.where(heartbeats.c.service == service)
    with db.connect() as c:
        at = c.execute(q.limit(1)).scalar()
    if at is None:
        return False
    return (datetime.now(timezone.utc) - aware(at)).total_seconds() <= max_age


def main(argv):
    if not argv:
        print("usage: python -m app.healthcheck <service> [max_age_seconds]")
        return 2
    max_age = int(argv[1]) if len(argv) > 1 else 60
    db = connect()
    try:
        ok = fresh(db, argv[0], max_age)
    except Exception as exc:
        print(f"unhealthy: {type(exc).__name__}")
        return 1
    finally:
        db.dispose()
    print("healthy" if ok else "stale heartbeat")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

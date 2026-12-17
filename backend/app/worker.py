from .detection import detect
import logging
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import sqlalchemy as sa
from .db import connect
from .schema_v1 import settings
from .schema_v3 import b, r, e
from .parsers import parse


def cleanup(db):
    with db.begin() as c:
        days = c.scalar(sa.select(settings.c.retention_days))
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        c.execute(b.delete().where(b.c.received < cutoff))


def process(db):
    now = datetime.now(timezone.utc)
    with db.begin() as c:
        job = c.execute(
            sa.select(b)
            .where(b.c.state == "queued", b.c.due <= now)
            .order_by(b.c.received)
            .limit(1)
            .with_for_update(skip_locked=True)
        ).first()
        if not job:
            return False
        attempts = job.attempts + 1
        errors = 0
        try:
            with c.begin_nested():
                zone = ZoneInfo(job.zone)
                ref = job.reference
                if not ref.tzinfo:
                    ref = ref.replace(tzinfo=timezone.utc)
                events = []
                for row in c.execute(sa.select(r).where(r.c.batch == job.id)):
                    try:
                        event = parse(job.kind, row.raw, zone, ref)
                    except (
                        ValueError,
                        TypeError,
                        AttributeError,
                        IndexError,
                        KeyError,
                        OverflowError,
                        RecursionError,
                    ):
                        errors += 1
                        c.execute(
                            r.update()
                            .where(r.c.id == row.id)
                            .values(
                                error=f"{job.kind} biçimi, zaman veya alan değeri geçersiz"
                            )
                        )
                    else:
                        events.append(dict(raw_id=row.id, **event))
                if events:
                    c.execute(e.insert(), events)
                    detect(c, job.id)
            values = dict(state="done", errors=errors)
        except Exception:
            logging.exception("Batch processing failed: %s", job.id)
            values = dict(
                state="failed" if attempts >= 3 else "queued",
                due=now + timedelta(seconds=2**attempts),
            )
        c.execute(
            b.update().where(b.c.id == job.id).values(attempts=attempts, **values)
        )
    if (
        errors != job.total
        and values["state"] == "done"
        and db.dialect.name == "postgresql"
    ):
        import redis
        from .operations import publish

        publish(redis.Redis(host="redis", socket_connect_timeout=1, socket_timeout=1))
    return True


if __name__ == "__main__":
    db = connect()
    deadline = 0
    from .pulse import beat

    while True:
        beat("worker")
        if time.monotonic() >= deadline:
            cleanup(db)
            deadline = time.monotonic() + 3600
        if not process(db):
            time.sleep(0.5)

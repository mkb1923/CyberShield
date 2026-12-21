from .detection import detect
from . import connectors, engine, rollup
import logging
import os
import signal
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import sqlalchemy as sa
from .db import connect, insert_rows
from .schema_v1 import settings
from .schema_v3 import b, r, e
from .parsers import parse
from .schema_v10 import batches
from .observability import heartbeat, setup_logging
from .tenancy import SYSTEM, org_ids, scope, use

log = logging.getLogger("cybershield.worker")
stats = dict(
    processed=0,
    failed=0,
    retried=0,
    recovered=0,
    events=0,
    line_errors=0,
    busy_ms=0.0,
    last_batch=None,
    last_ms=None,
)


def cleanup(db):
    """Apply each organization's retention period to its own batches."""
    for org in org_ids(db):
        with scope(org), db.begin() as c:
            days = c.scalar(sa.select(settings.c.retention_days))
            if not days:
                continue
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            rollup.lock_org(c, org)
            if c.dialect.name == "postgresql":
                from .risk_history import table

                c.execute(table.delete().where(table.c.observed_at < cutoff))
            if c.execute(b.delete().where(b.c.received < cutoff)).rowcount:
                # Deleted events must leave the aggregates too.
                rollup.rebuild(c)


def verify_audit(db):
    from .governance import scheduled_verification

    try:
        return scheduled_verification(db, org_ids, scope)
    except Exception:
        log.exception("Scheduled audit verification failed")
        return 0


def housekeeping(db):
    """Per organization: SLA breach notifications and external deliveries."""
    from .notify import flush, sla_sweep

    for org in org_ids(db):
        try:
            with scope(org), db.begin() as c:
                sla_sweep(c)
                flush(c)
        except Exception:
            log.exception("Housekeeping failed", extra=dict(org=org))


WORKER_ID = f"{socket.gethostname()}:{os.getpid()}"
LEASE = timedelta(seconds=int(os.getenv("CS_LEASE_SECONDS", "120")))
MAX_ATTEMPTS = int(os.getenv("CS_MAX_ATTEMPTS", "3"))
stop = threading.Event()


class LeaseLost(Exception):
    """Another worker took over the batch; this worker's work is rolled back."""


def claim(db, me=None):
    """Atomically move one due batch from queued to processing with a lease.

    ``FOR UPDATE SKIP LOCKED`` lets concurrent workers claim different
    batches without waiting; the claim commits immediately so the batch is
    visible as processing (with owner and lease) while it runs.
    """
    me = me or WORKER_ID
    now = datetime.now(timezone.utc)
    with scope(SYSTEM), db.begin() as c:
        job = c.execute(
            sa.select(b)
            .where(b.c.state == "queued", b.c.due <= now)
            .order_by(b.c.received)
            .limit(1)
            .with_for_update(skip_locked=True)
        ).first()
        if not job:
            return None
        org = c.scalar(
            sa.text("SELECT org_id FROM ingestion_batches WHERE id = :i"), {"i": job.id}
        )
        c.execute(
            batches.update()
            .where(batches.c.id == job.id)
            .values(
                state="processing",
                lease_owner=me,
                lease_until=now + LEASE,
                started=now,
                attempts=job.attempts + 1,
            )
        )
    return job, org, job.attempts + 1


def extend(db, bid, me):
    """Heartbeat for a long batch: push the lease forward while we own it."""
    with scope(SYSTEM), db.begin() as c:
        return c.execute(
            batches.update()
            .where(batches.c.id == bid, batches.c.lease_owner == me)
            .values(lease_until=datetime.now(timezone.utc) + LEASE)
        ).rowcount


def recover(db):
    """Requeue batches whose lease expired (worker crashed or hung).

    A batch whose attempts are used up goes to the dead-letter state
    ("failed") with the reason; the work of the lost worker was never
    committed, so nothing is duplicated.
    """
    now = datetime.now(timezone.utc)
    with scope(SYSTEM), db.begin() as c:
        stale = batches.c.state == "processing", batches.c.lease_until < now
        dead = c.execute(
            batches.update()
            .where(*stale, batches.c.attempts >= MAX_ATTEMPTS)
            .values(
                state="failed",
                lease_owner=None,
                lease_until=None,
                last_error="İşçi kirası süresi doldu (deneme hakkı bitti)",
            )
        ).rowcount
        back = c.execute(
            batches.update()
            .where(*stale)
            .values(
                state="queued",
                lease_owner=None,
                lease_until=None,
                due=now,
                last_error="İşçi kirası süresi doldu; yeniden kuyruğa alındı",
            )
        ).rowcount
    if dead or back:
        stats["recovered"] = stats.get("recovered", 0) + back
        log.warning("expired leases", extra=dict(requeued=back, dead_letter=dead))
    return back + dead


class Heartbeat(threading.Thread):
    def __init__(self, db, bid, me):
        super().__init__(daemon=True)
        self.db, self.bid, self.me = db, bid, me
        self.done = threading.Event()

    def run(self):
        while not self.done.wait(max(1, LEASE.total_seconds() / 3)):
            try:
                if not extend(self.db, self.bid, self.me):
                    return
            except Exception:
                log.exception("Lease heartbeat failed", extra=dict(batch=self.bid))


def process(db, me=None):
    """Claim and process one batch. Returns False when nothing is due."""
    me = me or WORKER_ID
    claimed = claim(db, me)
    if not claimed:
        return False
    job, org, attempts = claimed
    beat = Heartbeat(db, job.id, me)
    beat.start()
    try:
        with scope(org):
            return _process(db, job, org, attempts, me)
    except LeaseLost:
        log.warning("lease lost; work rolled back", extra=dict(batch=job.id))
        return True
    finally:
        beat.done.set()


def _process_safely(db, job, org, attempts, me):
    """Process an already claimed batch; a lost lease rolls back (tests)."""
    try:
        with scope(org):
            return _process(db, job, org, attempts, me)
    except LeaseLost:
        return True


def _process(db, job, org, attempts, me):
    now = datetime.now(timezone.utc)
    with db.begin() as c:
        use(c, org)
        errors = 0
        try:
            with c.begin_nested():
                zone = ZoneInfo(job.zone)
                ref = job.reference
                if not ref.tzinfo:
                    ref = ref.replace(tzinfo=timezone.utc)
                events = []
                checked = connectors.time_checked(job.kind)
                # Rows that already produced an event are skipped so that a
                # retried batch never inserts duplicates.
                done = sa.select(e.c.raw_id).where(e.c.raw_id == r.c.id).exists()
                for row in c.execute(sa.select(r).where(r.c.batch == job.id, ~done)):
                    try:
                        event = parse(job.kind, row.raw, zone, ref)
                        if checked:
                            connectors.check_time(event)
                    except connectors.TimeRejected as exc:
                        errors += 1
                        c.execute(
                            r.update().where(r.c.id == row.id).values(error=str(exc))
                        )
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
                    # The insert trigger touches rollup_state. Take the same
                    # tenant lock used for detection before the first write.
                    rollup.lock_org(c, org)
                    insert_rows(c, e.insert(), events)
                    rollup.apply(c, job.kind, events)
                    detect(c, job.id)
                    engine.run(c, job.id)
            values = dict(
                state="done",
                errors=errors,
                processed=datetime.now(timezone.utc),
                last_error=None,
            )
        except Exception as exc:
            log.exception("Batch processing failed", extra=dict(batch=job.id))
            dead = attempts >= MAX_ATTEMPTS
            values = dict(
                state="failed" if dead else "queued",
                due=now + timedelta(seconds=min(300, 2**attempts)),
                # Exception class only: messages can contain event data.
                last_error=f"{type(exc).__name__} (deneme {attempts}/{MAX_ATTEMPTS})",
            )
            stats["failed" if dead else "retried"] += 1
        # Commit only while we still own the lease; otherwise roll back.
        if not c.execute(
            batches.update()
            .where(
                batches.c.id == job.id,
                batches.c.lease_owner == me,
                batches.c.state == "processing",
            )
            .values(lease_owner=None, lease_until=None, **values)
        ).rowcount:
            raise LeaseLost()
    if values["state"] == "done":
        ms = (datetime.now(timezone.utc) - now).total_seconds() * 1000
        stats.update(
            processed=stats["processed"] + 1,
            events=stats["events"] + job.total - errors,
            line_errors=stats["line_errors"] + errors,
            busy_ms=round(stats["busy_ms"] + ms, 1),
            last_batch=job.id,
            last_ms=round(ms, 1),
        )
        log.info(
            "batch processed",
            extra=dict(batch=job.id, events=job.total - errors, ms=round(ms, 1)),
        )
    if (
        errors != job.total
        and values["state"] == "done"
        and db.dialect.name == "postgresql"
    ):
        import redis
        from .operations import publish

        publish(
            redis.Redis(
                host=os.getenv("REDIS_HOST", "redis"),
                port=int(os.getenv("REDIS_PORT", "6379")),
                socket_connect_timeout=1,
                socket_timeout=1,
            ),
            org,
        )
    return True


def main(db, once=False):
    """Worker loop: lease recovery, heartbeat, back-off, graceful shutdown.

    SIGTERM/SIGINT stop the loop after the current batch; an interrupted
    batch is never half-committed (one transaction) and its lease expires,
    so another worker picks it up. Database or Redis outages do not crash
    the process; it retries with a delay of up to 30 seconds.
    """
    deadline = beat = sweep = rescue = 0
    delay = 1
    name = "worker:" + WORKER_ID
    while not stop.is_set():
        try:
            if time.monotonic() >= rescue:
                recover(db)
                rescue = time.monotonic() + 15
            if time.monotonic() >= deadline:
                cleanup(db)
                verify_audit(db)
                deadline = time.monotonic() + 3600
            if time.monotonic() >= sweep:
                housekeeping(db)
                sweep = time.monotonic() + 60
            busy = process(db)
            if time.monotonic() >= beat:
                heartbeat(db, name, dict(stats, pid=os.getpid()))
                beat = time.monotonic() + 10
            delay = 1
            if not busy:
                if once:
                    return
                stop.wait(0.5)
        except Exception:
            log.exception("Worker loop error; retrying", extra=dict(service="worker"))
            if once:
                raise
            stop.wait(delay)
            delay = min(30, delay * 2)
    heartbeat(db, name, dict(stats, pid=os.getpid(), stopped=True))
    log.info("worker stopped", extra=dict(service="worker"))


def _graceful(*_):
    stop.set()


if __name__ == "__main__":
    setup_logging()
    signal.signal(signal.SIGTERM, _graceful)
    signal.signal(signal.SIGINT, _graceful)
    main(connect())

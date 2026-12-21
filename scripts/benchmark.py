"""Measured performance baseline on an isolated, temporary PostgreSQL database.

    CS_PG_URL=postgresql+psycopg://postgres:...@127.0.0.1/postgres \\
        python scripts/benchmark.py 1000 10000 100000
    # V10: worker processes and organizations (batches are spread evenly)
    CS_BENCH_WORKERS=4 CS_BENCH_ORGS=4 python scripts/benchmark.py 100000

For each size a NEW database (cs_bench_<random>) is created, migrated to head,
filled with synthetic Linux auth.log lines through the real ingestion API,
processed by the real worker (parsing, detection, analytics, correlation),
then API latencies are sampled. The database is dropped afterwards. Redis
database 15 is used for the cache and flushed at the end. Nothing else on
the host is touched. Results are printed as JSON; nothing is extrapolated.
"""

import json
import os
import platform
import random
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(ROOT))
os.environ.setdefault("TEST_DB", "sqlite://")  # replaced per run below

import redis  # noqa: E402
import sqlalchemy as sa  # noqa: E402
from sqlalchemy import event  # noqa: E402

PG = os.environ["CS_PG_URL"]
BATCH = 5000
WORKERS = int(os.getenv("CS_BENCH_WORKERS", "1"))
ORGS = int(os.getenv("CS_BENCH_ORGS", "1"))


def app_engine(url, size=5):
    from app.tenancy import install_hooks

    engine = sa.create_engine(url, pool_size=size)

    @event.listens_for(engine, "connect")
    def _role(dbapi, _):
        with dbapi.cursor() as cur:
            cur.execute("SET ROLE shield")
        dbapi.commit()

    return install_hooks(engine)


def drain(url, name):
    """One worker process: claim and process batches until the queue is empty."""
    from app.worker import process

    engine = app_engine(url, 2)
    idle = 0
    while idle < 3:
        idle = 0 if process(engine, name) else idle + 1
        if idle:
            time.sleep(0.2)
    engine.dispose()


def peak_rss_mib():
    import resource

    own = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    kids = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return round(own / 1024, 1), round(kids / 1024, 1)


def concurrent(url, cookies, path, clients=8, per_client=10):
    """``clients`` threads, each with its own TestClient, hitting one path."""
    from concurrent.futures import ThreadPoolExecutor

    from fastapi.testclient import TestClient

    from app import main as m

    def worker(_):
        cl = TestClient(m.app, headers={"Origin": m.origin, "X-CSRF": "1"})
        cl.cookies.update(cookies)
        out = []
        for _ in range(per_client):
            t = time.perf_counter()
            r = cl.get(path)
            out.append(((time.perf_counter() - t) * 1000, r.status_code))
        return out

    t0 = time.perf_counter()
    with ThreadPoolExecutor(clients) as pool:
        rows = [x for chunk in pool.map(worker, range(clients)) for x in chunk]
    wall = time.perf_counter() - t0
    ms = [x[0] for x in rows]
    return dict(
        clients=clients,
        requests=len(rows),
        errors=sum(1 for x in rows if x[1] != 200),
        p50_ms=pct(ms, 0.5),
        p95_ms=pct(ms, 0.95),
        requests_per_second=round(len(rows) / wall, 1),
    )


def queue_recovery(engine, cl, cache):
    """Simulated crash: 5 batches are claimed by a worker that disappears;
    measures the time for recover() + a live worker to finish them."""
    from app import worker
    from app.schema_v10 import batches
    from app.tenancy import SYSTEM, scope

    for k in range(5):
        cache.delete("api:testclient")
        cl.post("/api/ingest?kind=linux", content="\n".join(lines(200, seed=100 + k)))
    with scope(SYSTEM), engine.begin() as c:
        c.execute(
            batches.update()
            .where(batches.c.state == "queued")
            .values(
                state="processing",
                lease_owner="crashed",
                lease_until=datetime.now(timezone.utc) - timedelta(seconds=1),
            )
        )
    t0 = time.perf_counter()
    recovered = worker.recover(engine)
    while worker.process(engine, "rescuer"):
        pass
    with scope(SYSTEM), engine.connect() as c:
        left = c.scalar(
            sa.select(sa.func.count()).where(batches.c.state.in_(("queued", "processing")))
        )
    return dict(
        batches=5,
        recovered=recovered,
        left_unprocessed=left,
        seconds=round(time.perf_counter() - t0, 2),
    )


def lines(n, seed=7):
    rnd = random.Random(seed)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    ips = [f"198.51.100.{i}" for i in range(1, 200)] + [
        f"203.0.113.{i}" for i in range(1, 55)
    ]
    accounts = [f"user{i:03d}" for i in range(500)]
    out = []
    for i in range(n):
        t = now - timedelta(seconds=int(86400 * (1 - i / n)))
        ip, acct = rnd.choice(ips), rnd.choice(accounts)
        word = "Failed" if rnd.random() < 0.3 else "Accepted"
        out.append(
            f"{t:%Y-%m-%dT%H:%M:%SZ} bastion sshd: {word} password for {acct} from {ip} port 22"
        )
    return out


def pct(values, p):
    values = sorted(values)
    return round(values[min(len(values) - 1, int(len(values) * p))], 1)


def measure(cl, cache, method, path, body=None, runs=15):
    ms = []
    for _ in range(runs):
        cache.delete("api:testclient")  # keep the per-IP rate limit out of the way
        t = time.perf_counter()
        r = cl.request(method, path, json=body)
        ms.append((time.perf_counter() - t) * 1000)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
    return dict(p50_ms=pct(ms, 0.5), p95_ms=pct(ms, 0.95), runs=runs)


def run(n):
    from alembic import command
    from alembic.config import Config

    name = "cs_bench_" + secrets.token_hex(4)
    admin = sa.create_engine(PG, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.exec_driver_sql(f'CREATE DATABASE "{name}"')
        if not c.exec_driver_sql("SELECT 1 FROM pg_roles WHERE rolname='shield'").scalar():
            c.exec_driver_sql("CREATE ROLE shield NOLOGIN")
    url = sa.make_url(PG).set(database=name)
    try:
        os.environ["TEST_DB"] = url.render_as_string(hide_password=False)
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
        finally:
            os.chdir(cwd)
        engine = app_engine(url)

        from fastapi.testclient import TestClient

        from app import main as m
        from app.tenancy import scope

        cache = redis.Redis(host=os.getenv("REDIS_HOST", "127.0.0.1"), db=15)
        m.db, m.cache = engine, cache
        pw = secrets.token_urlsafe(16)
        with scope(1), engine.begin() as c:
            m.add_user(c, m.Create(name="bench", password=pw, role="Admin"), org=1)
        cl = TestClient(m.app, headers={"Origin": m.origin, "X-CSRF": "1"})
        assert cl.post("/api/login", json=dict(name="bench", password=pw)).status_code == 200
        orgs = [1]
        if ORGS > 1:
            owner = sa.create_engine(url)
            with owner.begin() as c:
                c.exec_driver_sql("UPDATE users SET platform_admin = true")
            owner.dispose()
            for k in range(1, ORGS):
                orgs.append(cl.post("/api/orgs", json=dict(name=f"Bench {k}")).json()["id"])

        data = lines(n)
        chunks = [data[i : i + BATCH] for i in range(0, n, BATCH)]
        t0 = time.perf_counter()
        for k, org in enumerate(orgs):
            if ORGS > 1:
                cache.delete("api:testclient")
                assert cl.post("/api/orgs/switch", json=dict(org=org)).status_code == 200
            for chunk in chunks[k::len(orgs)]:
                cache.delete("api:testclient")
                r = cl.post("/api/ingest?kind=linux", content="\n".join(chunk))
                assert r.status_code == 202, r.text
        if ORGS > 1:
            cl.post("/api/orgs/switch", json=dict(org=1))
        t1 = time.perf_counter()
        import multiprocessing as mp

        ctx = mp.get_context("fork")
        engine.dispose()
        procs = [
            ctx.Process(target=drain, args=(url.render_as_string(hide_password=False), f"bench{i}"))
            for i in range(WORKERS)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join()
        t2 = time.perf_counter()
        from app.tenancy import SYSTEM

        with scope(SYSTEM), engine.connect() as c:
            events = c.scalar(sa.text("SELECT count(*) FROM events"))
            alerts = c.scalar(sa.text("SELECT count(*) FROM alerts"))
            failed = c.scalar(sa.text("SELECT count(*) FROM ingestion_batches WHERE state <> 'done'"))
        from app import rollup

        with scope(1), engine.connect() as c:
            fresh = rollup.freshness(c)["fresh"]
            now_ = datetime.now(timezone.utc)
            check = rollup.compare(c, now_ - timedelta(days=7), now_, "day")
        start = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        end = datetime.now(timezone.utc).isoformat()
        hunt = dict(
            start=start,
            end=end,
            conditions=[
                dict(field="outcome", op="eq", value="failure"),
                dict(field="src_ip", op="cidr", value="203.0.113.0/24"),
            ],
        )
        api = {
            "GET /api/soc/overview?range=24h": measure(cl, cache, "GET", "/api/soc/overview?range=24h"),
            "GET /api/soc/overview?range=7d": measure(cl, cache, "GET", "/api/soc/overview?range=7d"),
            "GET /api/metrics": measure(cl, cache, "GET", "/api/metrics"),
            "GET /api/alerts": measure(cl, cache, "GET", "/api/alerts"),
            "GET /api/incidents": measure(cl, cache, "GET", "/api/incidents"),
            "GET /api/logs": measure(cl, cache, "GET", "/api/logs"),
            "GET /api/assets": measure(cl, cache, "GET", "/api/assets"),
            "POST /api/hunt/search (2 conditions, 48h)": measure(cl, cache, "POST", "/api/hunt/search", hunt),
        }
        cache.delete("api:testclient")
        conc = concurrent(url, dict(cl.cookies), "/api/soc/overview?range=24h")
        cache.delete("api:testclient")
        recovery = queue_recovery(engine, cl, cache)
        own, kids = peak_rss_mib()
        return dict(
            events_requested=n,
            events_stored=events,
            alerts=alerts,
            organizations=len(orgs),
            worker_processes=WORKERS,
            batches_not_done=failed,
            ingest_api_seconds=round(t1 - t0, 2),
            processing_seconds=round(t2 - t1, 2),
            processing_events_per_second=round(events / (t2 - t1), 1) if t2 > t1 else None,
            rollup_fresh=fresh,
            rollup_matches_raw_7d=check.get("equal") if isinstance(check, dict) else check,
            api=api,
            concurrent_api=conc,
            queue_recovery=recovery,
            peak_rss_mib=dict(benchmark_process=own, largest_worker_process=kids),
        )
    finally:
        try:
            engine.dispose()
        except NameError:
            pass
        with admin.connect() as c:
            c.exec_driver_sql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.dispose()
        try:
            redis.Redis(host=os.getenv("REDIS_HOST", "127.0.0.1"), db=15).flushdb()
        except redis.RedisError:
            pass


def environment():
    with sa.create_engine(PG).connect() as c:
        pg = c.exec_driver_sql("SHOW server_version").scalar()
    mem = None
    try:
        mem = round(
            int(Path("/proc/meminfo").read_text().split()[1]) / 1024 / 1024, 1
        )
    except (OSError, ValueError, IndexError):
        pass
    return dict(
        python=platform.python_version(),
        postgres=pg,
        cpus=os.cpu_count(),
        memory_gib=mem,
        platform=platform.platform(),
        measured_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        note="API via in-process TestClient (no network or nginx hop); "
        "workers are forked processes (CS_BENCH_WORKERS), batches spread over "
        "CS_BENCH_ORGS organizations.",
    )


if __name__ == "__main__":
    sizes = [int(x) for x in sys.argv[1:]] or [1000]
    print(json.dumps(dict(environment=environment(), runs=[run(n) for n in sizes]), indent=1))

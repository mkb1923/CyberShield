"""Frozen, scenario-labelled local telemetry. No network targets."""

import json
import os
import random
import resource
from datetime import datetime, timedelta, timezone
from time import perf_counter
from collections import defaultdict
from tests.test_tenancy_pg import pg, world  # noqa: F401
from tests.test_v10_correlation import enable
from tests.test_access import m
from app.worker import process
from app.tenancy import scope
from app.schema_v8 import alerts, cases
from app.schema_v4 import links
from app.schema_v3 import e
import sqlalchemy as sa

SPLITS = {"development": (104, 2), "validation": (811, 4), "heldout": (3701, 20)}
# Intent, failure count range, spacing range in seconds.
CASES = [
    ("office", False, 0, 2, 10, 80),
    ("after_hours", False, 1, 3, 15, 65),
    ("stale_service", False, 6, 16, 60, 150),
    ("mistakes", False, 2, 6, 2, 20),
    ("shared", False, 2, 5, 30, 90),
    ("maintenance", False, 0, 1, 1, 30),
    ("burst", True, 8, 19, 1, 9),
    ("slow", True, 9, 22, 42, 125),
    ("distributed", True, 6, 13, 15, 85),
    ("followup", True, 4, 9, 11, 55),
    ("spray", True, 5, 10, 10, 50),
    ("sparse", True, 6, 14, 140, 390),
]
BASE = {
    "brute_force",
    "success_after_failures",
    "password_spraying",
    "credential_stuffing",
}


def generate(rng, i, case):
    name, label, lo, hi, a, b = case
    n = rng.randint(lo, hi)
    gap = rng.randint(a, b)
    start = datetime(
        2026, 12, 1 + i % 20, 2 if name == "after_hours" else 10, tzinfo=timezone.utc
    )
    host = f"node{i}"
    lines = []
    for j in range(50):
        fail = j < n
        peer = j % 6 if name == "distributed" and fail else 0
        user = j % 7 if name in ("shared", "spray") else 0
        # Ambient successful traffic on the same host uses a separate identity.
        ambient = not fail and not (name in ("followup", "mistakes") and j == n)
        account = f"bg{i}" if ambient else f"user{i}_{user}"
        ip = f"10.{i}.{9 if ambient else peer}.1"
        stamp = start + timedelta(seconds=j * gap if not ambient else 10800 + j * 15)
        lines.append(
            f"{stamp:%Y-%m-%dT%H:%M:%SZ} {host} sshd: {'Failed' if fail else 'Accepted'} password for {account} from {ip} port 22"
        )
    if i % 5 == 0:
        lines[-1] = lines[-2]
    if i % 7 == 0:
        lines[-3] = f"{start:%Y-%m-%dT%H:%M:%SZ} {host} systemd: Session opened"
    rng.shuffle(lines)
    return host, lines


def metrics(items):
    tp = sum(y and p for y, p in items)
    fp = sum(not y and p for y, p in items)
    tn = sum(not y and not p for y, p in items)
    fn = sum(y and not p for y, p in items)

    def ratio(x, n):
        return round(x / n, 4) if n else None

    return dict(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
        fpr=ratio(fp, fp + tn),
        fnr=ratio(fn, tp + fn),
    )


def test_challenge(world):  # noqa: F811
    split = os.environ.get("CS_SPLIT", "development")
    seed, reps = SPLITS[split]
    rng = random.Random(seed)
    results = defaultdict(list)
    durations = []
    duplicate = observed = grouped = multi = parsed = 0
    for org, cl in [(1, world["root"]), (world["org2"], world["bob"])]:
        enable(cl, enabled=["auth_pressure"])
        fixtures = {}
        for i, case in enumerate(CASES * (reps // 2), 1):
            host, lines = generate(rng, i, case)
            fixtures[host] = (case, lines)
        for offset in range(0, len(fixtures), 12):
            chunk = list(fixtures.values())[offset : offset + 12]
            for side in (1, 0):
                body = "\n".join(line for _, lines in chunk for line in lines[side::2])
                t = perf_counter()
                assert (
                    cl.post("/api/ingest?kind=linux", content=body).status_code == 202
                )
                while process(m.db):
                    pass
                durations.append(perf_counter() - t)
        with scope(org), m.db.connect() as c:
            parsed += c.scalar(
                sa.select(sa.func.count())
                .select_from(e)
                .where(e.c.host.in_(fixtures.keys()))
            )
            rows = c.execute(
                sa.select(
                    e.c.host,
                    alerts.c.rule,
                    alerts.c.dimension,
                    alerts.c.group_key,
                    alerts.c.id,
                    sa.func.coalesce(cases.c.parent, cases.c.id),
                )
                .select_from(
                    e.join(links, links.c.raw_id == e.c.raw_id)
                    .join(alerts, alerts.c.id == links.c.alert_id)
                    .join(cases, cases.c.id == alerts.c.id)
                )
                .where(alerts.c.rule.in_(BASE | {"auth_pressure"}))
                .distinct()
            ).all()
        for host, (case, _) in fixtures.items():
            hits = [x for x in rows if x[0] == host]
            observed += len(hits)
            duplicate += len(hits) - len({(x[1], x[2], x[3]) for x in hits})
            if len(hits) > 1:
                multi += 1
                grouped += len({x[5] for x in hits}) == 1
            results["baseline"].append((case[1], any(x[1] in BASE for x in hits)))
            for k in (case[0], "expanded"):
                results[k].append((case[1], bool(hits)))
    assert (
        len(results["expanded"]) == len(CASES) * reps
        and parsed >= len(CASES) * reps * 49
    )
    print(
        "METRICS",
        json.dumps(
            dict(
                split=split,
                parsed=parsed,
                observed=observed,
                duplicate=duplicate,
                grouped=grouped,
                multi=multi,
                batch_ms=[
                    round(sorted(durations)[round((len(durations) - 1) * q)] * 1000, 2)
                    for q in (0.5, 0.95, 0.99)
                ],
                eps=round(parsed / sum(durations), 2),
                peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                results={k: metrics(v) for k, v in results.items()},
            )
        ),
    )

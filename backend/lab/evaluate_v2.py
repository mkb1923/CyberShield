"""Run the frozen V13 corpus (lab/scenarios_v2.py) through the real pipeline.

PostgreSQL with row level security, HTTP ingestion, the worker and every
correlation enabled (CS_EVAL_CORR=all, default; also recommended or none).
Three organizations. Requires CS_PG_URL (see README).

    CS_SPLIT=development python -m pytest -q -s lab/evaluate_v2.py
    CS_SPLIT=final CS_EVAL_OUT=../docs/evaluation-final.json python -m pytest ...

Scenario positive (actionable): at least one alert with severity Orta (medium)
or higher linked to a non-background activity event of the scenario's hosts.
"any" counts alerts of every severity, including context-downgraded ones.
"""

import json
import os
import resource
from collections import defaultdict
from time import perf_counter

import sqlalchemy as sa

from tests.test_tenancy_pg import pg, world  # noqa: F401
from tests.test_access import m
from app.worker import process
from app.tenancy import scope
from app.schema_v8 import alerts, cases
from app.schema_v4 import links
from app.schema_v3 import e
from lab.scenarios_v2 import build, noise, fingerprint, CATEGORIES, ORGS

ACTIONABLE = ("Orta", "Yüksek", "Kritik")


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
        accuracy=ratio(tp + tn, len(items)),
        fpr=ratio(fp, fp + tn),
        fnr=ratio(fn, tp + fn),
    )


def pct(values, q):
    values = sorted(values)
    return round(values[round((len(values) - 1) * q)], 2) if values else None


def post(cl, kind, lines, timings):
    for i in range(0, len(lines), 4000):
        body = "\n".join(lines[i : i + 4000])
        # The harness is one client address; clear only its request counters so
        # the per-address ingestion limit (120/min) does not pace the run.
        for key in m.cache.scan_iter("api:*"):
            m.cache.delete(key)
        for key in m.cache.scan_iter("ingest-ip:*"):
            m.cache.delete(key)
        t = perf_counter()
        res = cl.post(f"/api/ingest?kind={kind}", content=body)
        assert res.status_code == 202, res.text
        while process(m.db):
            pass
        timings.append((perf_counter() - t) * 1000)


def deliver(cl, batches, timings):
    by_kind = defaultdict(list)
    for kind, text in batches:
        by_kind[kind].append(text)
    for kind, lines in by_kind.items():
        post(cl, kind, lines, timings)


def test_evaluate(world):  # noqa: F811
    from tests.test_v10_correlation import enable
    from app.correlation import CORR

    split = os.environ.get("CS_SPLIT", "development")
    scenarios, bg = build(split)
    root = world["root"]
    org3 = root.post("/api/orgs", json=dict(name="Kurum C")).json()["id"]
    clients = {0: (1, root), 1: (world["org2"], world["bob"])}
    assert root.post("/api/orgs/switch", json=dict(org=org3)).status_code == 200
    clients[2] = (org3, root)
    timings, events_in = [], 0
    started = perf_counter()
    per_org = defaultdict(list)
    for s in scenarios:
        per_org[s.org].append((s, noise(s)))
    rows, marks = [], {}
    for slot in range(ORGS):
        org, cl = clients[slot]
        if slot == 2:
            assert cl.post("/api/orgs/switch", json=dict(org=org3)).status_code == 200
        elif cl is root:
            assert cl.post("/api/orgs/switch", json=dict(org=org)).status_code == 200
        # CS_EVAL_CORR: all (the frozen evaluation setting), recommended
        # (the defaults an administrator gets when enabling correlation) or
        # none (a fresh install, where correlation stays off).
        mode = os.environ.get("CS_EVAL_CORR", "all")
        if mode == "all":
            enable(cl, enabled=list(CORR))
        elif mode == "recommended":
            enable(cl)
        items = per_org[slot]
        history = [x for _, (h, _, _, _) in items for x in h] + [
            ("linux", x[1]) for x in bg[slot]
        ]
        events_in += len(history)
        deliver(cl, history, timings)
        with scope(org), m.db.begin() as c:
            marks[slot] = c.scalar(sa.select(sa.func.max(e.c.raw_id))) or 0
            # History is a past, already triaged period: close its incidents so
            # they do not absorb new evidence (an open incident extends).
            c.execute(cases.update().values(status="closed"))
        late = []
        for offset in range(0, len(items), 10):
            chunk = items[offset : offset + 10]
            deliver(cl, [x for _, (_, a, _, _) in chunk for x in a], timings)
            deliver(cl, [x for _, (_, _, b, d) in chunk if not d for x in b], timings)
            late += [x for _, (_, _, b, d) in chunk if d for x in b]
        deliver(cl, late, timings)
        events_in += sum(len(a) + len(b) for _, (_, a, b, _) in items)
        with scope(org), m.db.connect() as c:
            rows += [
                (slot, *x)
                for x in c.execute(
                    sa.select(
                        e.c.host,
                        e.c.account,
                        alerts.c.rule,
                        alerts.c.dimension,
                        alerts.c.group_key,
                        alerts.c.id,
                        alerts.c.severity,
                        sa.func.coalesce(cases.c.parent, cases.c.id),
                        alerts.c.details["context_points"].as_integer(),
                    )
                    .select_from(
                        e.join(links, links.c.raw_id == e.c.raw_id)
                        .join(alerts, alerts.c.id == links.c.alert_id)
                        .join(cases, cases.c.id == alerts.c.id)
                    )
                    .where(e.c.raw_id > marks[slot])
                    .distinct()
                ).all()
            ]
    elapsed = perf_counter() - started
    hosts = {}
    for s in scenarios:
        names = {x[2] for x in s.activity}
        for h in names:
            hosts[(s.org, h)] = s
    found = defaultdict(list)
    background_alerts = set()
    for slot, host, account, rule, dim, key, aid, sev, root_id, ctx in rows:
        s = hosts.get((slot, host))
        if s is None or (account or "").startswith("bg"):
            background_alerts.add((slot, aid))
            continue
        found[s.sid].append((rule, dim, key, aid, sev, root_id, ctx))
    results = defaultdict(list)
    per_rule = defaultdict(lambda: [0, 0])
    duplicate = alerts_total = multi = grouped = 0
    misses = []
    for s in scenarios:
        hits = {x[3]: x for x in found[s.sid]}.values()
        actionable = any(x[4] in ACTIONABLE for x in hits)
        anyhit = bool(hits)
        results["actionable"].append((s.label, actionable))
        results["any"].append((s.label, anyhit))
        results["cat:" + s.category].append((s.label, actionable))
        if s.variant != "default":
            results["variant:" + s.variant].append((s.label, actionable))
        alerts_total += len(hits)
        duplicate += len(hits) - len({(x[0], x[1], x[2]) for x in hits})
        if len(hits) > 1:
            multi += 1
            grouped += len({x[5] for x in hits}) == 1
        for rule in {x[0] for x in hits if x[4] in ACTIONABLE}:
            per_rule[rule][0 if s.label else 1] += 1
        if s.label != actionable:
            misses.append(
                [
                    s.sid,
                    s.category,
                    s.variant,
                    s.label,
                    sorted({(x[0], x[4], x[6]) for x in hits}),
                ]
            )
    summary = dict(
        split=split,
        correlation=os.environ.get("CS_EVAL_CORR", "all"),
        fingerprint=fingerprint(split),
        scenarios=len(scenarios),
        organizations=ORGS,
        events_ingested=events_in,
        categories=len(CATEGORIES),
        elapsed_s=round(elapsed, 1),
        events_per_s=round(events_in / elapsed, 1),
        batch_ms=dict(
            p50=pct(timings, 0.5), p95=pct(timings, 0.95), p99=pct(timings, 0.99)
        ),
        batches=len(timings),
        alerts_in_scenarios=alerts_total,
        duplicate_alerts=duplicate,
        duplicate_rate=round(duplicate / alerts_total, 4) if alerts_total else None,
        multi_alert_scenarios=multi,
        single_incident_groups=grouped,
        background_alerts=len(background_alerts),
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        results={k: metrics(v) for k, v in sorted(results.items())},
        actionable_rules_tp_fp={k: v for k, v in sorted(per_rule.items())},
        misclassified=misses,
    )
    print("METRICS", json.dumps(summary))
    if out := os.environ.get("CS_EVAL_OUT"):
        with open(out, "w") as f:
            json.dump(summary, f, indent=1, ensure_ascii=False)
    assert len(scenarios) == len(results["actionable"])

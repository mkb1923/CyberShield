"""Frozen synthetic challenge set for the default failed-login detector.
Run separately with pytest -s. No network access or real accounts required.
"""

import json
import resource
from datetime import datetime, timedelta, timezone
from statistics import median
from time import perf_counter

from tests.test_access import client, login, m  # noqa: F401
from tests.test_v9 import ingest, window
from tests.test_v10_correlation import alerts, enable
from app import correlation

# Label by scenario intent, independent of whether a rule fired.
# (scenario, concerning, count, spacing in seconds)
CASES = [
    ("manual retry", False, 3, 15),
    ("slow retry", False, 13, 75),
    ("stale scheduled password", False, 14, 8),
    ("device reconnect", False, 8, 4),
    ("password typo", False, 2, 3),
    ("slow service", False, 18, 90),
    ("short burst", True, 8, 2),
    ("dense burst", True, 17, 3),
    ("boundary", True, 11, 30),
    ("low frequency", True, 15, 50),
    ("repetition", True, 21, 7),
    ("sustained", True, 30, 13),
]


def test_evaluation(client, monkeypatch):  # noqa: F811
    login(client)
    enable(client)
    times = []
    orig = correlation.run

    def measured(*args):
        start = perf_counter()
        result = orig(*args)
        times.append(perf_counter() - start)
        return result

    monkeypatch.setattr(correlation, "run", measured)
    durations = []
    total = 0
    truth = set()
    keys = set()
    for i, (_, positive, n, gap) in enumerate(CASES, 1):
        key = f"192.0.2.{i}"
        keys.add(key)
        if positive:
            truth.add(key)
        start = datetime(2026, 12, i, 10, tzinfo=timezone.utc)
        lines = [
            f"{(start + timedelta(seconds=j * gap)):%Y-%m-%dT%H:%M:%SZ} host{i} sshd: Failed password for u{i} from {key} port 22"
            for j in range(n)
        ]
        t = perf_counter()
        ingest(client, "linux", "\n".join(lines))
        durations.append(perf_counter() - t)
        total += n
    rows = [
        a
        for a in alerts(client)
        if a["rule"] == "brute_force" and a["dimension"] == "src_ip"
    ]
    hits = {a["group_key"] for a in rows}
    assert hits <= keys and len(times) == len(CASES)
    tp, fp, tn, fn = (
        len(hits & truth),
        len(hits - truth),
        len(keys - (hits | truth)),
        len(truth - hits),
    )
    search = []
    for _ in range(10):
        t = perf_counter()
        res = client.post("/api/hunt/search", json=window())
        search.append(perf_counter() - t)
        assert res.status_code == 200 and res.json()["total"] == total
    print(
        json.dumps(
            dict(
                events=total,
                tp=tp,
                fp=fp,
                tn=tn,
                fn=fn,
                precision=tp / max(1, tp + fp),
                recall=tp / (tp + fn),
                f1=2 * tp / (2 * tp + fp + fn),
                extra_alerts=len(rows) - len(hits),
                events_per_second=total / sum(durations),
                correlation_input_per_second=total / sum(times),
                median_batch_ms=1000 * median(durations),
                median_hunt_ms=1000 * median(search),
                peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            )
        )
    )

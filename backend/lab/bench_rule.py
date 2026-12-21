"""Run from backend as python -m lab.bench_rule."""

from datetime import datetime, timezone, timedelta
from statistics import median
from time import perf_counter
from app.custom_rules import Definition, evaluate

rule = Definition(
    key="many_accounts",
    title="Distinct accounts",
    conditions=[dict(field="action", value="login")],
    group_by="host",
    distinct="account",
    threshold=5,
    window_seconds=3600,
)
start = datetime(2026, 12, 1, tzinfo=timezone.utc)
rows = [
    dict(
        id=i,
        occurred_at=start + timedelta(seconds=i),
        host="node",
        account=f"u{i % 500}",
        action="login",
    )
    for i in range(3000)
]
if __name__ == "__main__":
    times = []
    for _ in range(5):
        t = perf_counter()
        result = evaluate(rule, rows)
        times.append(1000 * (perf_counter() - t))
        assert result == {"node": (500, list(range(500)))}
    print(f"3000 events, 500 accounts, median of five: {median(times):.3f} ms")

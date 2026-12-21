"""Local synthetic event-time regression fixtures."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from app.correlation import _chain
from tests.test_access import client, login  # noqa: F401
from tests.test_v10_correlation import alerts, enable, fails
from tests.test_v9 import ingest


def test_second_foothold_and_reversed_order():
    def row(rule, i):
        stamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=i)
        return SimpleNamespace(id=i, rule=rule, first=stamp, last=stamp)

    rows = [
        row("new_source_login", 1),
        row("brute_force", 2),
        row("success_after_failures", 3),
        row("privilege_change", 4),
    ]
    assert len(_chain(rows[:2])) < 2
    assert [x.id for x in _chain(rows[::-1])] == [2, 3, 4]


def web(hour):
    return f"""192.0.2.66 - - [17/Dec/2026:{hour}:20:00 +0000] "GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 12 "-" "curl/8" """


def test_late_join_and_expired_evidence(client):  # noqa: F811
    login(client)
    enable(client, window_hours=1, enabled=["corr_cross_source"])
    ingest(client, "nginx", web("09"))
    ingest(client, "linux", "\n".join(fails(12)))
    assert not [a for a in alerts(client) if a["rule"] == "corr_cross_source"]
    ingest(client, "linux", "\n".join(fails(12, minute="09:00")))
    hits = [a for a in alerts(client) if a["rule"] == "corr_cross_source"]
    assert len(hits) == 1
    detail = hits[0]["details"]
    assert detail["sources"] == ["linux", "nginx"]
    assert all(x["first"] >= detail["parameters"]["start"] for x in detail["evidence"])
    assert len(hits[0]["evidence"]) == 13


def test_profile_noise_floor_cold_start_and_bounds():
    from app.correlation import Config, profile

    cfg = Config(baseline_factor=1.5, baseline_min=5)
    assert profile(cfg, [5] * 6, 100) is None
    assert profile(cfg, [1, 2, 3, 5, 8, 9, 10], 12) is None
    p = profile(cfg, [5] * 7, 100)
    assert (p["coverage_pct"], p["anomaly_score"], p["threshold_count"]) == (50, 100, 8)


def test_host_shift_with_explained_risk(client):  # noqa: F811
    login(client)
    enable(
        client,
        enabled=["corr_baseline_shift"],
        host_baseline=1,
        behavior_weight=12,
        baseline_days=7,
    )
    lines = [
        f"2026-12-{d:02}T08:00:{i:02}Z srv sshd: Accepted password for user{i} from 192.0.2.1 port 22"
        for d in range(1, 9)
        for i in range(60 if d == 8 else 4)
    ]
    ingest(client, "linux", "\n".join(lines[::-1]))
    hits = [a for a in alerts(client) if a["rule"] == "corr_baseline_shift"]
    assert len(hits) == 1 and hits[0]["group_key"] == "srv"
    assert hits[0]["details"]["history_days"] == 7
    factor = next(
        x for x in hits[0]["risk_now"]["components"] if x["factor"] == "behavior"
    )
    assert factor["value"] == 12

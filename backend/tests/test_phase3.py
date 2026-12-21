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


def test_indicator_boundaries_and_normalization():
    import pytest
    from app.intel import IocIn
    from app.engine import ioc_index, match_ioc

    item = IocIn(kind="domain", value="EXAMPLE.Test.")
    assert item.value == "example.test"
    index = ioc_index([item])
    assert match_ioc(index, text="https://sub.example.test/") == item
    assert not match_ioc(index, text="notexample.test example.test.local")
    for kind, value in [
        ("domain", "bad..test"),
        ("url", "file:///tmp/"),
        ("url", "https://a:b@example.test"),
    ]:
        with pytest.raises(ValueError):
            IocIn(kind=kind, value=value)


def test_hunt_list_limit_after_split():
    import pytest
    from app.hunt import Cond

    for value in ([], [""], ",".join(["a"] * 51)):
        with pytest.raises(ValueError):
            Cond(field="account", op="in", value=value)


def test_observed_graph_is_chronological(client):  # noqa: F811
    login(client)
    ingest(client, "linux", "\n".join(fails(12)[::-1]))
    aid = next(a["id"] for a in alerts(client) if a["rule"] == "brute_force")
    graph = client.get(f"/api/incidents/{aid}/graph").json()
    events = graph["observed"]
    assert len(events) == 12 and not graph["observed_truncated"]
    assert [e["at"] for e in events] == sorted(e["at"] for e in events)
    assert all(e["detections"] for e in events)


def test_playbook_retry_budget(client):  # noqa: F811
    import sqlalchemy as sa
    from tests.test_access import m
    from tests.test_v10_governance import incident, run_needing_approval
    from app.schema_v9 import playbook_runs as runs

    login(client)
    rid = run_needing_approval(client, incident(client))
    for attempt in range(4):
        with m.db.begin() as c:
            c.execute(runs.update().where(runs.c.id == rid).values(status="failed"))
        res = client.post(f"/api/playbooks/runs/{rid}/retry")
        assert res.status_code == (200 if attempt < 3 else 409)
    with m.db.connect() as c:
        log = c.scalar(sa.select(runs.c.log).where(runs.c.id == rid))
        assert len([x for x in log if x["result"] == "retry"]) == 3


def test_cooldown_after_closure(client):  # noqa: F811
    login(client)
    enable(client, enabled=["corr_cross_source"], cooldown_minutes=60)
    ingest(client, "linux", "\n".join(fails(12)))
    ingest(client, "nginx", web("07"))

    def hits():
        return [a for a in alerts(client) if a["rule"] == "corr_cross_source"]

    original = hits()[0]
    res = client.patch(
        f"/api/incidents/{original['incident']}",
        json=dict(
            status="closed", verdict="false_positive", note="Planned maintenance"
        ),
    )
    assert res.is_success
    ingest(client, "linux", "\n".join(fails(12, minute="07:40")))
    assert len(hits()) == 1
    ingest(client, "linux", "\n".join(fails(12, minute="09:00")))
    assert len(hits()) == 2


def test_smaller_fresh_peak_and_expiring_distinct_keys():
    from app.custom_rules import Definition, evaluate

    d = Definition(
        key="logins",
        title="Logins",
        conditions=[dict(field="action", value="login")],
        group_by="host",
        distinct="account",
        threshold=2,
        window_seconds=10,
    )
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = [
        dict(
            id=i,
            host="h",
            account=account,
            action="login",
            occurred_at=start + timedelta(seconds=i),
        )
        for i, account in [
            (0, "a"),
            (1, "b"),
            (2, "c"),
            (30, "d"),
            (31, "d"),
            (41, "e"),
            (50, None),
        ]
    ]
    assert evaluate(d, events) == {"h": (3, [0, 1, 2])}
    assert evaluate(d, events[::-1], {31}) == {"h": (2, [31, 41])}
    assert evaluate(d, events, {50}) == {}
    d.distinct = None
    assert evaluate(d, events, {50}) == {"h": (2, [41, 50])}

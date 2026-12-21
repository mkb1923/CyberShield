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

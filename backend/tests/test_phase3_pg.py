"""Real RLS with the same entity on two tenants and differently ordered linked events."""

# ruff: noqa: F401,F811
import pytest
from tests.test_tenancy_pg import world, pg, PG
from tests.test_v10_correlation import fails, enable, alerts
from tests.test_phase3 import web
from tests.test_v9 import ingest, window


@pytest.mark.skipif(not PG, reason="CS_PG_URL not set")
def test_late_join_respects_rls(world):
    a, b = world["root"], world["bob"]
    for cl in (a, b):
        enable(cl, enabled=["corr_cross_source"], window_hours=1)
    ingest(a, "nginx", web("09"))
    ingest(b, "linux", "\n".join(fails(12, minute="09:00")))

    def hits(cl):
        return [row for row in alerts(cl) if row["rule"] == "corr_cross_source"]

    assert not hits(a) and not hits(b)
    ingest(a, "linux", "\n".join(fails(12, minute="09:00")))
    assert len(hits(a)) == 1 and not hits(b)
    assert hits(a)[0]["details"]["sources"] == ["linux", "nginx"]
    assert a.post("/api/hunt/search", json=window()).is_success


def test_stop_isolation_and_authorization(world):
    a, b, analyst = world["root"], world["bob"], world["alice"]
    url = "/api/response/stop"
    body = dict(active=True, reason="Safety exercise")
    assert analyst.put(url, json=body).status_code == 403
    assert a.put("/api/governance", json=dict(separation_of_duties=True)).is_success
    assert a.put(url, json=body).is_success
    assert not b.get("/api/response/settings").json()["stop"]["active"]
    assert a.put(url, json=dict(active=False, reason="Resume")).status_code == 403

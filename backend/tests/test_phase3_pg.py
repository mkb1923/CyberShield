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
    assert a.put("/api/governance", json=dict(separation_of_duties=False)).is_success
    assert not b.get("/api/response/settings").json()["stop"]["active"]
    assert a.put(url, json=dict(active=False, reason="Resume")).status_code == 403


def test_hash_and_risk_history(world):
    import json
    from datetime import datetime, timezone
    from tests.test_v12_stix import bundle

    a, b = world["root"], world["bob"]
    digest = "ab" * 32
    url = "/api/intel/iocs"
    resp = a.post(url, json=dict(kind="sha256", value=digest.upper()))
    iid = resp.json()["id"]
    assert a.post(url, json=dict(kind="sha256", value=digest)).json()["id"] == iid
    assert a.post(url, json=dict(kind="sha1", value=digest)).status_code == 422
    event = dict(
        host="labhost",
        action="file_read",
        timestamp=datetime.now(timezone.utc).isoformat(),
        sha256=digest.upper(),
    )
    ingest(a, "json", json.dumps(event))
    hit = next(x for x in alerts(a) if x["rule"] == "ioc_match")
    assert hit["details"]["ioc"]["value"] == digest
    assert len(a.get(f"{url}/{iid}/history").json()["items"]) == 1
    assert b.get(f"{url}/{iid}/history").status_code == 404
    path = "/api/risk/history?kind=host&value=labhost"
    history = a.get(path).json()["items"]
    assert history[-1]["alert"] == hit["id"] and history[-1]["factors"]
    assert not b.get(path).json()["items"]
    assert a.put("/api/intel/hash-exempt", json=dict(values=[digest])).is_success
    ingest(a, "json", json.dumps(dict(event, host="allowed")))
    assert len(next(x for x in alerts(a) if x["rule"] == "ioc_match")["evidence"]) == 1
    obj = bundle()
    obj["objects"][0]["pattern"] = f"[file:hashes.'SHA-256' = '{digest}']"
    result = a.post("/api/intel/stix?preview=true", json=obj)
    assert result.json()["kinds"] == ["sha256"]


def test_offline_catalog_rls(world):
    a, b = world["root"], world["bob"]
    url = "/api/intel/attack-catalog"
    item = dict(
        id="T1110",
        name="Test fixture",
        description="Synthetic catalog check",
        tactics=["Fixture"],
    )
    data = dict(version="fixture1", source="Synthetic test", techniques=[item])
    assert a.put(url, json=dict(data, techniques=[item, item])).status_code == 422
    assert (
        a.put(url, json=dict(data, techniques=[dict(item, id="T1110.001")])).status_code
        == 422
    )
    assert a.put(url, json=data).is_success
    assert a.get("/api/intel/mitre").json()["catalog_version"] == "fixture1"
    assert b.get("/api/intel/mitre").json()["catalog_version"] is None

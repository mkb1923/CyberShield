# ruff: noqa: F811
from uuid import uuid4
import pytest
import sqlalchemy as sa
import stix2
from app import stix
from app.tenancy import scope
from app.engine import active_iocs, match_ioc, ioc_index
from tests.test_tenancy_pg import PG, pg, world  # noqa: F401

pytestmark = pytest.mark.skipif(not PG, reason="CS_PG_URL not set")
URL = "/api/intel/stix"


def obj(t, **kw):
    date = "2026-01-01T00:00:00.000Z"
    return dict(
        type=t,
        spec_version="2.1",
        id=t + "--" + str(uuid4()),
        created=date,
        modified=date,
        **kw,
    )


def bundle():
    i = obj(
        "indicator",
        pattern_type="stix",
        pattern="[ipv4-addr:value = '203.0.113.99']",
        valid_from="2026-01-01T00:00:00Z",
    )
    m = obj("malware", name="Synthetic", is_family=False)
    a = obj("attack-pattern", name="Test technique")
    r = obj(
        "relationship",
        relationship_type="indicates",
        source_ref=i["id"],
        target_ref=m["id"],
    )
    return dict(type="bundle", id="bundle--" + str(uuid4()), objects=[i, m, a, r])


def test_roundtrip_and_rls(world, pg):
    engine, url = pg
    owner = sa.create_engine(url)
    with owner.begin() as c:
        stix.install(c)
        stix.install(c)
    owner.dispose()
    data = bundle()
    root = world["root"]
    assert root.get("/api/ready").status_code == 200
    assert world["alice"].post(URL, json=data).status_code == 403
    assert root.post(URL, json=data).status_code == 200
    path = URL + "/" + data["id"]
    exported = root.get(path).json()
    assert exported == data
    assert len(stix2.parse(exported).objects) == 4
    assert world["bob"].get(path).status_code == 404
    assert root.post(URL, json=data).status_code == 409
    with scope(world["org2"]), engine.connect() as c:
        assert c.scalar(sa.select(sa.func.count()).select_from(stix.objects)) == 0
    with scope(1), engine.connect() as c:
        assert match_ioc(ioc_index(active_iocs(c)), ip="203.0.113.99")
    i = data["objects"][0]
    i.update(revoked=True, modified="2026-02-01T00:00:00.000Z")
    data["id"] = "bundle--" + str(uuid4())
    assert root.post(URL, json=data).status_code == 200
    with scope(1), engine.connect() as c:
        assert not match_ioc(ioc_index(active_iocs(c)), ip="203.0.113.99")


def test_malformed_and_limits(world):
    root = world["root"]
    assert root.post(URL, content=b"x" * (stix.MAX_BYTES + 1)).status_code == 413
    for n, change in [
        (0, dict(pattern="[ipv4-addr:value = 'bad']")),
        (1, dict(is_family="false")),
        (2, dict(name=None)),
        (3, dict(source_ref="bad")),
    ]:
        data = bundle()
        data["objects"][n].update(change)
        assert root.post(URL, json=data).status_code == 422
        assert root.get(URL + "/" + data["id"]).status_code == 404

# ruff: noqa: F811
from tests.test_access import client, login, m  # noqa: F401
from tests.test_v10_metrics import scrape, value, LINES


def test_ready_independent_from_live(client, monkeypatch):
    assert client.get("/api/ready").json() == {"ready": True}

    def fail():
        raise ConnectionError("offline")

    monkeypatch.setattr(m.cache, "ping", fail)
    assert client.get("/api/ready").status_code == 503
    assert client.get("/api/livez").status_code == 200


def test_lag_and_depth(client):
    from app import worker

    login(client)
    assert client.post("/api/ingest?kind=linux", content=LINES).status_code == 202
    text = scrape(client)
    assert value(text, "cybershield_queue_depth") == 1
    assert value(text, "cybershield_ingest_lag_seconds") >= 0
    assert worker.process(m.db)
    text = scrape(client)
    assert value(text, "cybershield_queue_depth") == 0
    assert value(text, "cybershield_ingest_lag_seconds") == 0
    assert value(text, "cybershield_rollup_age_seconds") >= 0

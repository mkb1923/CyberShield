"""V10 observability: shared (multi-process) request metrics, worker counters
from heartbeats, queue/ingestion/detector/rollup gauges, the scrape token and
label hygiene."""

# ruff: noqa: F811
import re

from tests.test_access import client, login, m  # noqa: F401

LINES = "\n".join(
    f"2026-12-17T12:00:{i:02d}Z srv sshd: Failed password for ada from 192.0.2.44 port 22"
    for i in range(12)
)


def scrape(cl, **kw):
    r = cl.get("/api/metrics", **kw)
    assert r.status_code == 200, r.text
    return r.text


def value(text, name, **labels):
    lab = ",".join(f'{k}="{v}"' for k, v in labels.items())
    pat = re.escape(f"{name}{{{lab}}}" if lab else name) + r" (\S+)"
    found = re.search("^" + pat + "$", text, re.M)
    return None if found is None else float(found[1])


def test_metrics_cover_queue_workers_detectors_and_rollups(client):
    from app import worker
    from app.schema_v8 import heartbeats

    with m.db.begin() as c:  # per-test database; earlier tests leave heartbeats
        c.execute(heartbeats.delete())
    login(client)
    assert client.post("/api/ingest?kind=linux", content=LINES).status_code == 202
    text = scrape(client)
    assert value(text, "cybershield_queue_batches", state="queued") == 1
    assert value(text, "cybershield_queue_oldest_seconds") >= 0
    assert value(text, "cybershield_ingest_lines_last_hour") == 12
    worker.stats.update(processed=0, events=0, line_errors=0, busy_ms=0.0)
    assert worker.process(m.db)
    from app.observability import heartbeat

    heartbeat(m.db, "worker:test:1", dict(worker.stats, pid=1))
    heartbeat(m.db, "worker:test:2", dict(processed=4, events=40, pid=2))
    text = scrape(client)
    assert value(text, "cybershield_queue_batches", state="done") == 1
    assert value(text, "cybershield_worker_instances") == 2
    assert value(text, "cybershield_worker_batches_total", result="processed") == 5
    assert value(text, "cybershield_worker_events_total") == 52
    assert value(text, "cybershield_rollup_stale_orgs") == 0
    assert value(text, "cybershield_up") == 1
    # Each metric family is declared once.
    helps = re.findall(r"^# HELP (\S+)", text, re.M)
    assert len(helps) == len(set(helps))


def test_request_counters_are_shared_through_redis(client):
    login(client)
    for _ in range(3):
        client.get("/api/me")
    text = scrape(client)
    assert (
        value(text, "cybershield_http_requests_total", route="/api/me", status="2xx")
        >= 3
    )
    assert value(text, "cybershield_metrics_store_up") == 1
    # A second API process writes to the same store: simulate its traffic.
    from app import metrics

    metrics.record(m.cache, "/api/me", 200, 12.0)
    text2 = scrape(client)
    assert value(
        text2, "cybershield_http_requests_total", route="/api/me", status="2xx"
    ) == (
        value(text, "cybershield_http_requests_total", route="/api/me", status="2xx")
        + 1
    )
    inf = value(text2, "cybershield_http_request_duration_ms_bucket", le="+Inf")
    assert inf == value(text2, "cybershield_http_request_duration_ms_count")


def test_labels_carry_no_tenant_or_personal_data(client):
    login(client)
    client.post("/api/ingest?kind=linux", content=LINES)
    client.get("/api/logs?ip=192.0.2.44")
    text = scrape(client)
    for label in re.findall(r"\{([^}]*)\}", text):
        assert "192.0.2" not in label and "ada" not in label
        keys = {x.split("=")[0] for x in label.split(",")}
        assert keys <= {"route", "status", "le", "state", "rule", "result", "service"}
    # Raw paths never become labels, only route templates.
    client.get("/api/incidents/12345")
    assert "12345" not in scrape(client)


def test_scrape_token(client, monkeypatch):
    assert client.get("/api/metrics").status_code == 401
    monkeypatch.setenv("CS_METRICS_TOKEN", "short")
    assert (
        client.get(
            "/api/metrics", headers={"authorization": "Bearer short"}
        ).status_code
        == 401
    )
    secret = "m" * 40
    monkeypatch.setenv("CS_METRICS_TOKEN", secret)
    assert (
        client.get(
            "/api/metrics", headers={"authorization": "Bearer " + "x" * 40}
        ).status_code
        == 401
    )
    text = scrape(client, headers={"authorization": "Bearer " + secret})
    assert value(text, "cybershield_up") == 1
    # The token opens only the metrics endpoint.
    assert (
        client.get(
            "/api/logs", headers={"authorization": "Bearer " + secret}
        ).status_code
        == 401
    )


def test_metrics_survive_cache_outage(client, monkeypatch):
    login(client)

    class Down:
        def __getattr__(self, name):
            raise ConnectionError("down")

    from app import metrics

    metrics.record(Down(), "/api/me", 200, 1.0)  # never raises
    from app.metrics import Out, http_metrics

    out = Out()
    http_metrics(out, Down())
    assert "cybershield_metrics_store_up 0" in out.text()

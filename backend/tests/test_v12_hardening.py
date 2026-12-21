# ruff: noqa: F811
import logging
import sys
from tests.test_access import client, login, m  # noqa: F401
from app.observability import JsonFormatter


def test_rate_limits(client):
    login(client)
    for path, key, n in [
        ("ingest?kind=linux", "ingest-ip:", 120),
        ("oidc/start", "oidc:", 10),
        ("intel/stix", "exchange:", 20),
    ]:
        m.cache.set(key + "testclient", n, ex=60)
        response = client.request(
            "GET" if path == "oidc/start" else "POST", "/api/" + path
        )
        assert response.status_code == 429
        assert 0 < m.cache.ttl(key + "testclient") <= 60


def test_exception_does_not_log_secret():
    try:
        raise ValueError("confidential-parameter")
    except ValueError:
        record = logging.LogRecord(
            "cybershield", 40, "test", 1, "operation failed", (), sys.exc_info()
        )
    data = JsonFormatter().format(record)
    assert "ValueError" in data and "confidential-parameter" not in data

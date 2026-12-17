import http.client
import json
import os
import logging
from urllib.parse import urlsplit
import sqlalchemy as sa
from .schema_v4 import alerts


def deliver(db, cache):
    url = os.getenv("ALERT_WEBHOOK")
    if not url:
        return
    try:
        u = urlsplit(url)
        if u.scheme != "https":
            raise ValueError
        with db.connect() as c:
            items = c.execute(
                sa.select(alerts.c.id, alerts.c.rule, alerts.c.score).where(
                    alerts.c.score >= 75
                )
            ).all()
        for a in items:
            key = f"sent:{a.id}"
            if cache.exists(key):
                continue
            conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=4)
            try:
                conn.request(
                    "POST",
                    (u.path or "/") + ("?" + u.query if u.query else ""),
                    json.dumps(dict(a._mapping)),
                    {"Content-Type": "application/json"},
                )
                if 200 <= conn.getresponse().status < 300:
                    cache.set(key, "1")
                else:
                    raise ValueError
            finally:
                conn.close()
            break
    except Exception:
        logging.warning("Webhook delivery failed")

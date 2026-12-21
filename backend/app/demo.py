"""Demo mode: a SEPARATE organization filled with clearly labelled synthetic data.

    python -m app.demo --admin <existing-user> [--events 2000]

* Creates a new organization named "DEMO · Sentetik veri" with
  ``organizations.demo = true``. If a demo organization already exists the
  command stops; existing organizations and their data are never modified.
* The named existing user becomes Admin of the demo organization only, so the
  demo appears in that user's organization switcher with a DEMO badge.
* All addresses come from the RFC 5737 documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24); every asset carries ``demo = true``.
* Events go through the normal pipeline (raw lines → worker → detections), so
  alerts and incidents are produced by the real detection logic, not invented.
"""

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import sqlalchemy as sa

from .db import connect
from .schema_v3 import b, r
from .schema_v9 import assets, audit, memberships, organizations, users
from .tenancy import create_org, scope
from .worker import process

NAME = "DEMO · Sentetik veri"


def linux_lines(n, now, rnd):
    hosts = ["web-01", "bastion", "db-01"]
    accounts = [f"demo.user{i:02d}" for i in range(40)]
    normal = [f"198.51.100.{i}" for i in range(10, 60)]
    out = []
    for i in range(n):
        t = now - timedelta(seconds=int(7 * 86400 * (1 - i / n)))
        ok = rnd.random() > 0.08
        out.append(
            f"{t:%Y-%m-%dT%H:%M:%SZ} {rnd.choice(hosts)} sshd: "
            f"{'Accepted' if ok else 'Failed'} password for {rnd.choice(accounts)} "
            f"from {rnd.choice(normal)} port 22"
        )
    t0 = now - timedelta(hours=3)
    # Brute force followed by a success from the same source.
    out += [
        f"{t0 + timedelta(seconds=4 * i):%Y-%m-%dT%H:%M:%SZ} bastion sshd: Failed password for root from 203.0.113.66 port 22"
        for i in range(40)
    ]
    out.append(
        f"{t0 + timedelta(minutes=3):%Y-%m-%dT%H:%M:%SZ} bastion sshd: Accepted password for root from 203.0.113.66 port 22"
    )
    # Password spraying from a small address range.
    t1 = now - timedelta(hours=1)
    out += [
        f"{t1 + timedelta(seconds=3 * i):%Y-%m-%dT%H:%M:%SZ} web-01 sshd: Failed password for demo.user{i:02d} from 192.0.2.{20 + i % 4} port 22"
        for i in range(30)
    ]
    return sorted(out)


def nginx_lines(now):
    t = now - timedelta(minutes=50)
    paths = [
        "/item?id=1%27%20OR%201=1--",
        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "/../../etc/passwd",
        "/.env",
        "/.git/config",
        "/wp-login.php",
    ]
    return [
        f'203.0.113.150 - - [{(t + timedelta(seconds=i)):%d/%b/%Y:%H:%M:%S +0000}] "GET {p} HTTP/1.1" 404 120 "-" "demo-scanner"'
        for i, p in enumerate(paths * 2)
    ]


def queue(c, kind, lines, now):
    uid = str(uuid4())
    c.execute(
        b.insert().values(
            id=uid,
            kind=kind,
            zone="UTC",
            reference=now,
            received=now,
            total=len(lines),
            due=now,
            errors=0,
            state="queued",
            attempts=0,
        )
    )
    c.execute(
        r.insert(), [dict(batch=uid, line=i, raw=x) for i, x in enumerate(lines, 1)]
    )


def build(db, admin, events=2000, seed=7):
    rnd = random.Random(seed)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    with db.begin() as c:
        if c.scalar(sa.select(organizations.c.id).where(organizations.c.demo)):
            raise SystemExit("Bir demo kurumu zaten var; hiçbir şey değiştirilmedi.")
        uid = c.scalar(sa.select(users.c.id).where(users.c.name == admin))
        if not uid:
            raise SystemExit(f"Kullanıcı bulunamadı: {admin}")
        org = create_org(c, NAME, demo=True)
        with scope(org):
            c.execute(
                memberships.insert().values(user_id=uid, org_id=org, role="Admin")
            )
            c.execute(
                assets.insert(),
                [
                    dict(
                        kind="host",
                        value="bastion",
                        name="DEMO bastion",
                        criticality="critical",
                        category="server",
                        os="Ubuntu 24.04",
                        owner="demo-ops",
                        environment="production",
                        tags=["demo"],
                        demo=True,
                        label="Sentetik",
                    ),
                    dict(
                        kind="host",
                        value="web-01",
                        name="DEMO web-01",
                        criticality="high",
                        category="webapp",
                        os="Debian 12",
                        owner="demo-web",
                        environment="production",
                        tags=["demo"],
                        demo=True,
                        label="Sentetik",
                    ),
                    dict(
                        kind="account",
                        value="root",
                        name="DEMO root",
                        criticality="critical",
                        category="identity",
                        os="",
                        owner="demo-iam",
                        environment="production",
                        tags=["demo"],
                        demo=True,
                        label="Sentetik",
                    ),
                ],
            )
            queue(c, "linux", linux_lines(events, now, rnd), now)
            queue(c, "nginx", nginx_lines(now), now)
            c.execute(
                audit.insert().values(
                    org_id=org,
                    at=now,
                    actor="demo-generator",
                    action="DEMO create",
                    target=f"org {org}",
                    ip="local",
                    status=200,
                    request_id=str(uuid4()),
                    category="access",
                )
            )
    while process(db):
        pass
    with scope(org), db.connect() as c:
        counts = {
            t: c.scalar(sa.text(f"SELECT count(*) FROM {t}"))
            for t in ("events", "alerts", "incidents", "assets")
        }
    return dict(org=org, name=NAME, **counts)


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m app.demo")
    p.add_argument("--admin", required=True, help="existing user to grant demo access")
    p.add_argument("--events", type=int, default=2000)
    a = p.parse_args(argv)
    print(json.dumps(build(connect(), a.admin, max(100, min(a.events, 20000)))))


if __name__ == "__main__":
    main()

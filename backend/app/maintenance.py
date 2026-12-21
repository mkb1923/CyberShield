"""Operator maintenance tasks that need the database owner role.

    python -m app.maintenance audit-retention            # dry run, prints counts
    python -m app.maintenance audit-retention --apply    # deletes expired rows
    python -m app.maintenance platform-admin NAME        # may create organizations
    python -m app.maintenance audit-verify               # hash chains + head hashes
    python -m app.maintenance mfa-reset NAME             # account recovery (MFA)
    python -m app.maintenance revoke-sessions [NAME]     # one user or everyone
    python -m app.maintenance rollup-rebuild             # SOC aggregates, all orgs

The application role can only SELECT and INSERT audit records (append-only),
so audit retention runs separately with the owner credentials. Each
organization's ``settings.audit_days`` applies to its own records; records
without an organization (pre-authentication events) use the longest period
configured by any organization. Nothing is deleted without ``--apply``.
"""

import argparse
import json
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

from .db import connect
from .schema_v9 import audit, settings, users


def audit_retention(engine, apply=False, now=None):
    now = now or datetime.now(timezone.utc)
    report = []
    with engine.begin() as c:
        periods = dict(c.execute(sa.select(settings.c.id, settings.c.audit_days)).all())
        longest = max(periods.values(), default=365)
        targets = [(org, days) for org, days in periods.items()] + [(None, longest)]
        for org, days in targets:
            if not days or days < 30:
                # Guard against accidental configuration: never below 30 days.
                days = max(days or 0, 30)
            cutoff = now - timedelta(days=days)
            mine = audit.c.org_id.is_(None) if org is None else audit.c.org_id == org
            cond = sa.and_(mine, audit.c.at < cutoff)
            if c.dialect.name == "postgresql":
                # Remove only a prefix of the organization's hash chain so the
                # remaining chain still verifies (see migration 010).
                seq = sa.column("chain_seq")
                last = c.scalar(
                    sa.select(sa.func.max(seq)).select_from(audit).where(cond)
                )
                cond = sa.and_(mine, seq <= (last or 0))
            n = c.scalar(sa.select(sa.func.count()).select_from(audit).where(cond))
            if apply and n:
                c.execute(audit.delete().where(cond))
            report.append(
                dict(org=org, days=days, expired=n, deleted=bool(apply and n))
            )
    return report


def audit_verify(c, org):
    """Recompute one organization's audit hash chain (PostgreSQL only)."""
    row = c.execute(
        sa.text("SELECT * FROM cs_audit_verify(:o)"), dict(o=org or 0)
    ).one()
    return dict(
        org=org,
        checked=row.checked,
        intact=row.broken_at is None,
        broken_at=row.broken_at,
        first_seq=row.first_seq,
        head=row.head,
    )


def platform_admin(engine, name, revoke=False):
    """Grant (or revoke) the global platform administrator flag.

    The flag is not writable by the application role, so it is changed here
    with the owner credentials (e.g. ``docker compose run --rm migrate``).
    """
    with engine.begin() as c:
        done = c.execute(
            users.update()
            .where(users.c.name == name.lower())
            .values(platform_admin=not revoke)
        ).rowcount
        if done:
            c.execute(
                audit.insert().values(
                    at=datetime.now(timezone.utc),
                    actor="maintenance",
                    action="PLATFORM ADMIN " + ("REVOKE" if revoke else "GRANT"),
                    target=name.lower(),
                    ip="local",
                    status=200,
                    request_id=f"maintenance-{datetime.now(timezone.utc):%Y%m%d%H%M%S}",
                    category="access",
                )
            )
    return bool(done)


def _audit(c, action, target, category="security"):
    c.execute(
        audit.insert().values(
            at=datetime.now(timezone.utc),
            actor="maintenance",
            action=action,
            target=target,
            ip="local",
            status=200,
            request_id=f"maintenance-{datetime.now(timezone.utc):%Y%m%d%H%M%S}",
            category=category,
        )
    )


def mfa_reset(engine, name):
    """Last-resort account recovery: remove a user's MFA and end sessions.

    Verify the person's identity out of band before running this."""
    from .schema_v10 import recovery_codes, sessions, users as u10

    with engine.begin() as c:
        uid = c.scalar(sa.select(u10.c.id).where(u10.c.name == name.lower()))
        if not uid:
            return False
        c.execute(
            u10.update()
            .where(u10.c.id == uid)
            .values(
                mfa_enabled=False, mfa_secret=None, mfa_pending=None, mfa_last_step=None
            )
        )
        c.execute(recovery_codes.delete().where(recovery_codes.c.user_id == uid))
        c.execute(sessions.delete().where(sessions.c.user_id == uid))
        _audit(c, "MFA RESET", name.lower())
    return True


def revoke_sessions(engine, name=None):
    from .schema_v10 import sessions, users as u10

    with engine.begin() as c:
        q = sessions.delete()
        if name:
            q = q.where(
                sessions.c.user_id
                == sa.select(u10.c.id)
                .where(u10.c.name == name.lower())
                .scalar_subquery()
            )
        n = c.execute(q).rowcount
        _audit(c, f"SESSIONS REVOKED ({n})", name.lower() if name else "*")
    return n


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m app.maintenance")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("audit-retention")
    r.add_argument("--apply", action="store_true", help="delete (default: dry run)")
    sub.add_parser("audit-verify", help="verify every organization's chain")
    pa = sub.add_parser("platform-admin")
    pa.add_argument("name")
    pa.add_argument("--revoke", action="store_true")
    mr = sub.add_parser("mfa-reset")
    mr.add_argument("name")
    rs = sub.add_parser("revoke-sessions")
    rs.add_argument("name", nargs="?")
    sub.add_parser("rollup-rebuild")
    args = p.parse_args(argv)
    if args.cmd == "rollup-rebuild":
        from . import rollup
        from .tenancy import scope, use

        engine = connect(owner=True)
        out = {}
        with engine.connect() as c:
            orgs = [x for (x,) in c.execute(sa.text("SELECT id FROM organizations"))]
        for org in orgs:
            with scope(org), engine.begin() as c:
                use(c, org)
                out[org] = rollup.rebuild(c, org)
        print(json.dumps(out))
        return
    if args.cmd == "mfa-reset":
        ok = mfa_reset(connect(owner=True), args.name)
        raise SystemExit(0 if ok else "Kullanıcı bulunamadı")
    if args.cmd == "revoke-sessions":
        print(json.dumps(dict(revoked=revoke_sessions(connect(owner=True), args.name))))
        return
    if args.cmd == "platform-admin":
        ok = platform_admin(connect(owner=True), args.name, args.revoke)
        raise SystemExit(0 if ok else "Kullanıcı bulunamadı")
    if args.cmd == "audit-verify":
        with connect(owner=True).connect() as c:
            orgs = [0] + [
                x for (x,) in c.execute(sa.text("SELECT id FROM organizations"))
            ]
            out = [audit_verify(c, o) for o in orgs]
        print(json.dumps(out))
        raise SystemExit(0 if all(x["intact"] for x in out) else 1)
    if args.cmd == "audit-retention":
        print(json.dumps(audit_retention(connect(owner=True), apply=args.apply)))


if __name__ == "__main__":
    main()

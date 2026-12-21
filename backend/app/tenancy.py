"""Organization context and tenant isolation helpers.

The active organization lives in a context variable. On PostgreSQL every
transaction starts with ``set_config('app.org', <org>, true)`` so row level
security (revision 009) filters every statement, including exports, reports,
background jobs and ad-hoc lookups by id. Unset means org 0, which owns nothing.
"""

import re
from contextlib import contextmanager
from contextvars import ContextVar

import sqlalchemy as sa
from sqlalchemy import event

SYSTEM = -1
ORG: ContextVar[int] = ContextVar("cybershield_org", default=0)


def current():
    return ORG.get()


@contextmanager
def scope(org):
    token = ORG.set(int(org))
    try:
        yield
    finally:
        ORG.reset(token)


def install_hooks(engine):
    """Bind the context organization to every PostgreSQL transaction."""
    if engine.dialect.name != "postgresql":
        return engine

    @event.listens_for(engine, "begin")
    def _begin(conn):
        cur = conn.connection.dbapi_connection.cursor()
        try:
            cur.execute("SELECT set_config('app.org', %s, true)", (str(ORG.get()),))
        finally:
            cur.close()

    return engine


def use(c, org):
    """Switch the current transaction to ``org`` (workers only)."""
    if c.dialect.name == "postgresql":
        c.exec_driver_sql("SELECT set_config('app.org', %s, true)", (str(int(org)),))


def next_rule_version(c):
    from .schema_v4 import versions

    if c.dialect.name == "postgresql":
        # Settings locks are tenant-local, but rule versions are global.
        # Take the lock before the MAX query so it sees the previous commit.
        c.exec_driver_sql("SELECT pg_advisory_xact_lock(729138012)")
        return c.scalar(sa.text("SELECT cs_next_rule_version()"))
    return (c.scalar(sa.select(sa.func.max(versions.c.version))) or 0) + 1


def org_ids(db):
    from .schema_v9 import organizations

    with db.connect() as c:
        return [
            x
            for (x,) in c.execute(
                sa.select(organizations.c.id).order_by(organizations.c.id)
            )
        ]


def slugify(name):
    s = re.sub(
        r"[^a-z0-9]+", "-", name.lower().translate(str.maketrans("çğıöşü", "cgiosu"))
    )
    return s.strip("-")[:50] or "org"


def create_org(c, name, demo=False):
    """Create an organization with default settings, rules and policies.

    Runs inside the caller's transaction and switches it to the new org.
    """
    from .schema_v1 import settings as settings_v1
    from .schema_v4 import versions, defaults
    from .schema_v8 import policies, DEFAULT_POLICIES
    from .schema_v9 import organizations, settings, SLA_HOURS

    slug = slugify(name)
    if c.scalar(sa.select(organizations.c.id).where(organizations.c.slug == slug)):
        slug = (slug[:40] + "-" + str(abs(hash(name)) % 10000))[:50]
    org = c.execute(
        organizations.insert()
        .values(name=name, slug=slug, demo=demo)
        .returning(organizations.c.id)
    ).scalar()
    use(c, org)
    with scope(org):
        c.execute(settings_v1.insert().values(id=org, retention_days=90))
        c.execute(
            settings.update()
            .where(settings.c.id == org)
            .values(
                dry_run=True,
                protected_networks=["127.0.0.0/8", "::1/128"],
                sla_hours=SLA_HOURS,
                baselines=dict(login_hours_min_history=20, volume_factor=3.0),
            )
        )
        c.execute(
            versions.insert().values(version=next_rule_version(c), config=defaults)
        )
        c.execute(policies.insert(), DEFAULT_POLICIES)
    return org


def members(roles=None, org=None):
    """SQL condition: user is an active member of ``org`` (default: current)."""
    from .schema_v1 import users
    from .schema_v9 import memberships as ms

    q = sa.select(ms.c.user_id).where(ms.c.org_id == (org or ORG.get()), ms.c.active)
    if roles:
        q = q.where(ms.c.role.in_(roles))
    return users.c.id.in_(q)

"""Revision 009: organizations, tenant isolation and V9 workflow tables.

Isolation model
---------------
Every tenant-owned row carries ``org_id``. On PostgreSQL the tables listed in
``TENANT`` have row level security enabled: a row is visible to, and may only
be written by, a transaction whose ``app.org`` setting equals its ``org_id``.
The setting is applied at the start of every transaction from a context
variable (see ``tenancy.py``); a missing setting resolves to org 0, which owns
nothing, so code that forgets to choose an organization sees no data.
Background workers run as ``-1`` (system) only while they look for work and
switch to the owning organization before touching tenant data.

SQLite (used by the unit tests) has no row level security. There the column
defaults to organization 1 and isolation is verified by the PostgreSQL test
module ``tests/test_tenancy_pg.py``.
"""

import sqlalchemy as sa

from .schema_v1 import users as users_v1, sessions as sessions_v1, audit as audit_v1
from .schema_v3 import keys as keys_v3
from .schema_v8 import (
    batches as batches_v8,
    assets as assets_v8,
    cases as cases_v8,
    settings as settings_v8,
    _add_column,
)

meta = sa.MetaData()
ext = sa.MetaData()
C = sa.Column
S = sa.String
T = sa.DateTime(timezone=True)

ORG_DEFAULT = "1"

TENANT = [
    "settings",
    "ingestion_batches",
    "raw_logs",
    "events",
    "rule_versions",
    "alerts",
    "alert_events",
    "incidents",
    "incident_history",
    "notifications",
    "assets",
    "iocs",
    "incident_evidence",
    "response_policies",
    "response_actions",
    "ip_restrictions",
    "insights",
    "saved_searches",
    "detection_rules",
    "incident_tasks",
    "incident_links",
    "playbooks",
    "playbook_runs",
    "notification_prefs",
    "notification_channels",
    "deliveries",
    "log_sources",
]
# Tables that keep org_id but are looked up before an organization is known
# (credentials). Their endpoints filter by organization explicitly.
SCOPED = ["ingestion_keys", "audit_log"]

organizations = sa.Table(
    "organizations",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("name", S(100), nullable=False, unique=True),
    C("slug", S(50), nullable=False, unique=True),
    C("demo", sa.Boolean, nullable=False, server_default=sa.false()),
    C("created_at", T, server_default=sa.func.now()),
)

memberships = sa.Table(
    "memberships",
    meta,
    C("user_id", S, primary_key=True),
    C("org_id", sa.ForeignKey("organizations.id"), primary_key=True),
    C("role", S(20), nullable=False),
    C("active", sa.Boolean, nullable=False, server_default=sa.true()),
    sa.CheckConstraint("role in ('Viewer','Analyst','Admin')"),
)


def org_col():
    return C("org_id", sa.Integer, nullable=False, server_default=ORG_DEFAULT)


log_sources = sa.Table(
    "log_sources",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("name", S(100), nullable=False),
    C("kind", S(20), nullable=False),
    C("description", S(300)),
    C("created_by", S(50)),
    C("created_at", T, server_default=sa.func.now()),
    C("last_seen", T),
    C("events", sa.BigInteger, nullable=False, server_default="0"),
    C("failures", sa.BigInteger, nullable=False, server_default="0"),
    C("disabled", sa.Boolean, nullable=False, server_default=sa.false()),
    sa.UniqueConstraint("org_id", "name"),
)

saved_searches = sa.Table(
    "saved_searches",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("name", S(100), nullable=False),
    C("query", sa.JSON, nullable=False),
    C("owner", S(50), nullable=False),
    C("shared", sa.Boolean, nullable=False, server_default=sa.false()),
    C("created_at", T, server_default=sa.func.now()),
)

detection_rules = sa.Table(
    "detection_rules",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("key", S(60), nullable=False),
    C("version", sa.Integer, nullable=False),
    C("definition", sa.JSON, nullable=False),
    C("enabled", sa.Boolean, nullable=False, server_default=sa.true()),
    C("current", sa.Boolean, nullable=False, server_default=sa.true()),
    C("author", S(50), nullable=False),
    C("note", S(300)),
    C("created_at", T, server_default=sa.func.now()),
    sa.UniqueConstraint("org_id", "key", "version"),
)

incident_tasks = sa.Table(
    "incident_tasks",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("incident", sa.Integer, index=True),
    C("title", S(200), nullable=False),
    C("done", sa.Boolean, nullable=False, server_default=sa.false()),
    C("done_by", S(50)),
    C("done_at", T),
    C("position", sa.Integer, nullable=False, server_default="0"),
    C("source", S(60)),
)

incident_links = sa.Table(
    "incident_links",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("incident", sa.Integer, index=True),
    C("other", sa.Integer, index=True),
    C("relation", S(20), nullable=False),
    C("created_by", S(50)),
    C("created_at", T, server_default=sa.func.now()),
    sa.UniqueConstraint("incident", "other"),
)

playbooks = sa.Table(
    "playbooks",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("name", S(100), nullable=False),
    C("description", S(500)),
    C("trigger", sa.JSON, nullable=False),
    C("steps", sa.JSON, nullable=False),
    C("enabled", sa.Boolean, nullable=False, server_default=sa.true()),
    C("updated_by", S(50)),
    C("updated_at", T, server_default=sa.func.now()),
    sa.UniqueConstraint("org_id", "name"),
)

playbook_runs = sa.Table(
    "playbook_runs",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("playbook", sa.ForeignKey("playbooks.id", ondelete="CASCADE"), index=True),
    C("incident", sa.Integer, index=True),
    C("status", S(20), nullable=False),
    C("dry_run", sa.Boolean, nullable=False),
    C("log", sa.JSON, nullable=False),
    C("position", sa.Integer, nullable=False, server_default="0"),
    C("started_by", S(50)),
    C("started_at", T, server_default=sa.func.now()),
    C("finished_at", T),
    sa.UniqueConstraint("playbook", "incident"),
)

notification_prefs = sa.Table(
    "notification_prefs",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("user_id", S(36), nullable=False),
    C("min_severity", S(20), nullable=False, server_default="Yüksek"),
    C("assignments", sa.Boolean, nullable=False, server_default=sa.true()),
    C("sla", sa.Boolean, nullable=False, server_default=sa.true()),
    sa.UniqueConstraint("org_id", "user_id"),
)

notification_channels = sa.Table(
    "notification_channels",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("kind", S(20), nullable=False),
    C("name", S(100), nullable=False),
    C("target", S(500), nullable=False),
    C("min_severity", S(20), nullable=False, server_default="Kritik"),
    C("enabled", sa.Boolean, nullable=False, server_default=sa.false()),
    C("created_by", S(50)),
    C("created_at", T, server_default=sa.func.now()),
    sa.CheckConstraint("kind in ('webhook','email')"),
)

deliveries = sa.Table(
    "deliveries",
    meta,
    C("id", sa.Integer, primary_key=True),
    org_col(),
    C("channel", sa.ForeignKey("notification_channels.id", ondelete="CASCADE")),
    C("dedupe", S(120), nullable=False),
    C("subject", S(300), nullable=False),
    C("status", S(20), nullable=False),
    C("attempts", sa.Integer, nullable=False, server_default="0"),
    C("error", S(300)),
    C("at", T, server_default=sa.func.now()),
    sa.UniqueConstraint("channel", "dedupe"),
)


def _extend(old, *cols):
    return sa.Table(old.name, ext, *[c._copy() for c in old.columns], *cols)


ADDED = {
    "users": [
        C("platform_admin", sa.Boolean, nullable=False, server_default=sa.false())
    ],
    "sessions": [C("org_id", sa.Integer)],
    "ingestion_keys": [
        org_col(),
        C("source", sa.Integer),
        C("name", S(100)),
        C("created_by", S(50)),
        C("last_used", T),
    ],
    "audit_log": [
        C("org_id", sa.Integer),
        C("category", S(30)),
        C("resource", S(200)),
        C("changes", sa.JSON),
    ],
    "assets": [
        C("name", S(150)),
        C("category", S(30), nullable=False, server_default="server"),
        C("os", S(100)),
        C("owner", S(100)),
        C("environment", S(30), nullable=False, server_default="production"),
        C("tags", sa.JSON),
        C("last_seen", T),
        C("status", S(20), nullable=False, server_default="unknown"),
        C("risk", sa.Integer, nullable=False, server_default="0"),
        C("demo", sa.Boolean, nullable=False, server_default=sa.false()),
    ],
    "incidents": [
        C("priority", S(5), nullable=False, server_default="P3"),
        C("tags", sa.JSON),
        C("sla_due", T),
        C("escalated", sa.Integer, nullable=False, server_default="0"),
        C("merged_into", sa.Integer),
        C("acknowledged_at", T),
    ],
    "ingestion_batches": [C("source", sa.Integer)],
    "settings": [
        C("sla_hours", sa.JSON),
        C("baselines", sa.JSON),
        C("audit_days", sa.Integer, nullable=False, server_default="365"),
        C("evidence_days", sa.Integer, nullable=False, server_default="365"),
    ],
}

users = _extend(users_v1, *[c._copy() for c in ADDED["users"]])
sessions = _extend(sessions_v1, *[c._copy() for c in ADDED["sessions"]])
keys = _extend(keys_v3, *[c._copy() for c in ADDED["ingestion_keys"]])
assets = _extend(assets_v8, *[c._copy() for c in ADDED["assets"]])
cases = _extend(cases_v8, *[c._copy() for c in ADDED["incidents"]])
settings = _extend(settings_v8, *[c._copy() for c in ADDED["settings"]])
batches = _extend(batches_v8, *[c._copy() for c in ADDED["ingestion_batches"]])
audit = _extend(audit_v1, *[c._copy() for c in ADDED["audit_log"]])

# Tables that get only the org_id column.
ORG_ONLY = [t for t in TENANT if t not in meta.tables]

# Foreign keys to pre-009 tables, added on PostgreSQL only.
PG_FKS = [
    ("memberships", "user_id", "users", "CASCADE"),
    ("incident_tasks", "incident", "incidents", "CASCADE"),
    ("incident_links", "incident", "incidents", "CASCADE"),
    ("incident_links", "other", "incidents", "CASCADE"),
    ("playbook_runs", "incident", "incidents", "CASCADE"),
]

SLA_HOURS = {"Kritik": 4, "Yüksek": 24, "Orta": 72, "Düşük": 168}
PRIORITY = {"Kritik": "P1", "Yüksek": "P2", "Orta": "P3", "Düşük": "P4"}

# Per-organization unique constraints replace the global ones of revision 008.
PG_UNIQUES = [
    (
        "assets",
        "assets_kind_value_key",
        "ux_assets_org_kind_value",
        "org_id, kind, value",
    ),
    (
        "iocs",
        "iocs_kind_value_source_key",
        "ux_iocs_org",
        "org_id, kind, value, source",
    ),
    (
        "response_policies",
        "response_policies_name_key",
        "ux_policies_org_name",
        "org_id, name",
    ),
]

INDEXES = [
    ("ix_events_org_time", "events", "org_id, occurred_at"),
    ("ix_alerts_org_time", "alerts", "org_id, occurred_at"),
    ("ix_incidents_org_status", "incidents", "org_id, status"),
    ("ix_events_account_time", "events", "account, occurred_at"),
    ("ix_events_host_time", "events", "host, occurred_at"),
    ("ix_audit_org_at", "audit_log", "org_id, at"),
    ("ix_memberships_org", "memberships", "org_id"),
]


def install(c, default_org="Varsayılan kurum"):
    """Create the V9 schema. Existing data moves to organization 1."""
    pg = c.dialect.name == "postgresql"
    meta.create_all(c)
    for table, cols in ADDED.items():
        for col in cols:
            _add_column(c, table, col)
    for table in ORG_ONLY:
        _add_column(c, table, org_col())
    c.execute(organizations.insert().values(id=1, name=default_org, slug="default"))
    c.execute(
        sa.text(
            "INSERT INTO memberships (user_id, org_id, role, active) "
            "SELECT id, 1, role, true FROM users"
        )
    )
    c.execute(users.update().where(users.c.role == "Admin").values(platform_admin=True))
    c.execute(sa.text("UPDATE audit_log SET org_id = 1"))
    c.execute(
        sa.text("UPDATE assets SET name = value, status = 'unknown' WHERE name IS NULL")
    )
    c.execute(
        settings.update().values(
            sla_hours=SLA_HOURS,
            baselines=dict(login_hours_min_history=20, volume_factor=3.0),
        )
    )
    for name, table, cols in INDEXES:
        c.exec_driver_sql(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({cols})")
    if not pg:
        return
    c.exec_driver_sql("SELECT setval('organizations_id_seq', 1)")
    for table, col, ref, action in PG_FKS:
        c.exec_driver_sql(
            f"ALTER TABLE {table} ADD FOREIGN KEY ({col}) REFERENCES {ref} (id) "
            f"ON DELETE {action}"
        )
    c.exec_driver_sql(
        "DROP INDEX IF EXISTS ux_batches_idempotency;"
        "CREATE UNIQUE INDEX ux_batches_org_idempotency "
        "ON ingestion_batches (org_id, idempotency)"
    )
    for table, old, new, cols in PG_UNIQUES:
        c.exec_driver_sql(f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {old}")
        c.exec_driver_sql(f"CREATE UNIQUE INDEX {new} ON {table} ({cols})")
    c.exec_driver_sql(
        """
        CREATE FUNCTION cs_org() RETURNS integer LANGUAGE sql STABLE AS $$
          SELECT COALESCE(NULLIF(current_setting('app.org', true), '')::integer, 0)
        $$;
        -- Rule versions stay globally unique because alerts reference them by
        -- number; the function sees every organization's versions.
        CREATE FUNCTION cs_next_rule_version() RETURNS integer
          LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public AS $$
          SELECT COALESCE(MAX(version), 0) + 1 FROM rule_versions
        $$;
        REVOKE ALL ON FUNCTION cs_next_rule_version() FROM PUBLIC;
        """
    )
    for table in TENANT:
        c.exec_driver_sql(
            f"""
            ALTER TABLE {table} ALTER COLUMN org_id SET DEFAULT cs_org();
            ALTER TABLE {table} ADD CONSTRAINT {table}_org_fk
              FOREIGN KEY (org_id) REFERENCES organizations (id);
            ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_isolation ON {table}
              USING (cs_org() = -1 OR org_id = cs_org())
              WITH CHECK (org_id = cs_org() OR (cs_org() = -1 AND org_id > 0));
            """
        )
    c.exec_driver_sql(
        "ALTER TABLE ingestion_keys ALTER COLUMN org_id DROP DEFAULT;"
        "ALTER TABLE ingestion_keys ADD CONSTRAINT ingestion_keys_org_fk "
        "FOREIGN KEY (org_id) REFERENCES organizations (id);"
        "ALTER TABLE audit_log ALTER COLUMN org_id SET DEFAULT "
        "NULLIF(GREATEST(cs_org(), 0), 0)"
    )

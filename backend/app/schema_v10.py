"""Revision 011: identity security (MFA, sessions) and durable job leases.

Identity data (users, sessions, recovery codes) is global, like in revision
009: a user may belong to several organizations. Organization security
policy (MFA requirement, session lifetimes) lives on ``organizations``.

TOTP secrets are stored encrypted with the data key (see ``secretbox.py``);
recovery codes are stored only as SHA-256 hashes of 80-bit random values.
"""

import sqlalchemy as sa

from .schema_v8 import _add_column
from .schema_v9 import (
    batches as batches_v9,
)
from .schema_v9 import (
    organizations as orgs_v9,
)
from .schema_v9 import (
    sessions as sessions_v9,
)
from .schema_v9 import (
    users as users_v9,
)

meta = sa.MetaData()
ext = sa.MetaData()
C = sa.Column
S = sa.String
B = sa.BigInteger

recovery_codes = sa.Table(
    "recovery_codes",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("user_id", S, nullable=False, index=True),
    C("code_hash", S(64), nullable=False, unique=True),
    C("used_at", B),
)

ADDED = {
    "users": [
        C("mfa_enabled", sa.Boolean, nullable=False, server_default=sa.false()),
        C("mfa_secret", sa.Text),
        C("mfa_pending", sa.Text),
        C("mfa_last_step", B),
        C("mfa_enrolled_at", B),
    ],
    "sessions": [
        C("sid", S(32)),
        C("created", B),
        C("last_seen", B),
        C("deadline", B),
        C("ip", S(64)),
        C("agent", S(200)),
        C("mfa_at", B),
        C("reauth_at", B),
    ],
    "organizations": [
        C("mfa_required", sa.Boolean, nullable=False, server_default=sa.false()),
        C("session_idle", sa.Integer, nullable=False, server_default="900"),
        C("session_lifetime", sa.Integer, nullable=False, server_default="28800"),
    ],
    "ingestion_batches": [
        C("lease_owner", S(100)),
        C("lease_until", sa.DateTime(timezone=True)),
        C("last_error", S(300)),
        C("started", sa.DateTime(timezone=True)),
    ],
}


def _extend(old):
    return sa.Table(
        old.name,
        ext,
        *[c._copy() for c in old.columns],
        *[c._copy() for c in ADDED[old.name]],
    )


users = _extend(users_v9)
sessions = _extend(sessions_v9)
organizations = _extend(orgs_v9)
batches = _extend(batches_v9)

INDEXES = [
    ("ux_sessions_sid", "sessions", "sid", True),
    ("ix_batches_state_due", "ingestion_batches", "state, due", False),
    ("ix_batches_org_state", "ingestion_batches", "org_id, state", False),
]


def install(c):
    pg = c.dialect.name == "postgresql"
    meta.create_all(c)
    for table, cols in ADDED.items():
        for col in cols:
            _add_column(c, table, col)
    # Existing sessions get a public id so they can be listed and revoked.
    rnd = "md5(random()::text || digest)" if pg else "lower(hex(randomblob(16)))"
    c.exec_driver_sql(f"UPDATE sessions SET sid = substr({rnd}, 1, 32)")
    for name, table, cols, unique in INDEXES:
        u = "UNIQUE " if unique else ""
        c.exec_driver_sql(f"CREATE {u}INDEX IF NOT EXISTS {name} ON {table} ({cols})")
    if pg:
        c.exec_driver_sql(
            "ALTER TABLE recovery_codes ADD FOREIGN KEY (user_id) "
            "REFERENCES users (id) ON DELETE CASCADE"
        )
    # Batches claimed by a V9 worker never leave "processing"; none exist,
    # because V9 workers held the row lock instead. Nothing to migrate.


def install_012(c):
    """Rollup tables under the same row level security as other tenant data."""
    from .rollup import TABLES, meta as rollup_meta

    rollup_meta.create_all(c)
    if c.dialect.name != "postgresql":
        return
    for table in TABLES:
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


def install_013(c):
    """Correlation configuration and false-positive suppressions."""
    from .correlation import meta as corr_meta

    corr_meta.create_all(c)
    _add_column(c, "settings", sa.Column("correlations", sa.JSON))
    if c.dialect.name != "postgresql":
        return
    c.exec_driver_sql(
        """
        ALTER TABLE suppressions ALTER COLUMN org_id SET DEFAULT cs_org();
        ALTER TABLE suppressions ADD CONSTRAINT suppressions_org_fk
          FOREIGN KEY (org_id) REFERENCES organizations (id);
        ALTER TABLE suppressions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE suppressions FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation ON suppressions
          USING (cs_org() = -1 OR org_id = cs_org())
          WITH CHECK (org_id = cs_org() OR (cs_org() = -1 AND org_id > 0));
        CREATE INDEX ix_suppressions_match ON suppressions (rule, dimension, group_key);
        """
    )


def install_014(c):
    """Workbench reviews, evidence store, verification history, compliance
    workspace, playbook versions and governance settings."""
    from . import governance

    governance.meta.create_all(c)
    _add_column(c, "settings", sa.Column("governance", sa.JSON))
    _add_column(c, "incident_evidence", sa.Column("category", sa.String(30)))
    if c.dialect.name != "postgresql":
        return
    for table in governance.TABLES:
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
        """
        ALTER TABLE evidence_files ADD CONSTRAINT evidence_files_incident_fk
          FOREIGN KEY (incident) REFERENCES incidents (id) ON DELETE CASCADE;
        ALTER TABLE incident_reviews ADD CONSTRAINT incident_reviews_incident_fk
          FOREIGN KEY (incident) REFERENCES incidents (id) ON DELETE CASCADE;
        ALTER TABLE evidence_access ADD CONSTRAINT evidence_access_file_fk
          FOREIGN KEY (file) REFERENCES evidence_files (id) ON DELETE CASCADE;
        ALTER TABLE playbook_versions ADD CONSTRAINT playbook_versions_playbook_fk
          FOREIGN KEY (playbook) REFERENCES playbooks (id) ON DELETE CASCADE;
        """
    )

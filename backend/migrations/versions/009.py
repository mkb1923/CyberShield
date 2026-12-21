"""Organizations, PostgreSQL row level security and V9 workflow tables.

Existing data, users and audit history move to organization 1 ("Varsayılan
kurum"). Every existing user keeps their role as a membership of that
organization; existing Admins become platform administrators.
"""

from alembic import op
from app.schema_v9 import install

revision = "009"
down_revision = "008"

NEW = [
    "organizations",
    "memberships",
    "log_sources",
    "saved_searches",
    "detection_rules",
    "incident_tasks",
    "incident_links",
    "playbooks",
    "playbook_runs",
    "notification_prefs",
    "notification_channels",
    "deliveries",
]


def upgrade():
    install(op.get_bind())
    op.execute("GRANT SELECT ON organizations TO shield")
    op.execute("GRANT INSERT ON organizations TO shield")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON memberships TO shield")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE ON "
        + ", ".join(t for t in NEW if t not in ("organizations", "memberships"))
        + " TO shield"
    )
    op.execute(
        "GRANT DELETE ON saved_searches, incident_links, incident_tasks TO shield"
    )
    op.execute(
        "GRANT USAGE ON SEQUENCE "
        + ", ".join(f"{t}_id_seq" for t in NEW if t not in ("memberships",))
        + " TO shield"
    )
    op.execute("GRANT INSERT ON rule_versions TO shield")
    op.execute("GRANT EXECUTE ON FUNCTION cs_next_rule_version() TO shield")
    op.execute("GRANT UPDATE (org_id, digest) ON sessions TO shield")
    op.execute("GRANT INSERT ON settings TO shield")

"""Investigation workbench (post-incident reviews), evidence file store with
SHA-256 and access history, audit verification history, compliance workspace,
playbook versions and approval governance settings (row level security)."""

from alembic import op
from app.schema_v10 import install_014

revision = "014"
down_revision = "013"

TABLES = (
    "incident_reviews",
    "evidence_files",
    "evidence_access",
    "audit_verifications",
    "compliance_records",
    "compliance_tasks",
    "playbook_versions",
)


def upgrade():
    install_014(op.get_bind())
    op.execute(
        "GRANT SELECT, INSERT, UPDATE ON incident_reviews, compliance_records, "
        "compliance_tasks TO shield"
    )
    # Evidence content and hashes are immutable for the application role;
    # only the soft-delete columns can change.
    op.execute("GRANT SELECT, INSERT ON evidence_files TO shield")
    op.execute("GRANT UPDATE (removed_by, removed_at) ON evidence_files TO shield")
    op.execute(
        "GRANT SELECT, INSERT ON evidence_access, audit_verifications, "
        "playbook_versions TO shield"
    )
    op.execute(
        "GRANT USAGE ON SEQUENCE "
        + ", ".join(t + "_id_seq" for t in TABLES)
        + " TO shield"
    )


def downgrade():
    for t in reversed(TABLES):
        op.execute(f"DROP TABLE {t}")
    op.execute("ALTER TABLE settings DROP COLUMN governance")
    op.execute("ALTER TABLE incident_evidence DROP COLUMN category")

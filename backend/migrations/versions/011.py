"""Identity security (MFA, recovery codes, session inventory, organization
session policy) and durable job leases for the ingestion queue.

Only adds tables, columns and indexes; existing sessions stay valid and get a
public id. Runs in one transaction.
"""

from alembic import op

from app.schema_v10 import install

revision = "011"
down_revision = "010"


def upgrade():
    install(op.get_bind())
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON recovery_codes TO shield")
    op.execute("GRANT USAGE ON SEQUENCE recovery_codes_id_seq TO shield")
    op.execute(
        "GRANT UPDATE (last_seen, deadline, mfa_at, reauth_at) ON sessions TO shield"
    )
    op.execute(
        "GRANT UPDATE (mfa_required, session_idle, session_lifetime) "
        "ON organizations TO shield"
    )


def downgrade():
    op.execute("DROP TABLE recovery_codes")
    for table, cols in (
        (
            "users",
            "mfa_enabled, mfa_secret, mfa_pending, mfa_last_step, mfa_enrolled_at",
        ),
        ("sessions", "sid, created, last_seen, deadline, ip, agent, mfa_at, reauth_at"),
        ("organizations", "mfa_required, session_idle, session_lifetime"),
        ("ingestion_batches", "lease_owner, lease_until, last_error, started"),
    ):
        for col in cols.split(", "):
            op.execute(f"ALTER TABLE {table} DROP COLUMN {col}")
    op.execute("DROP INDEX IF EXISTS ix_batches_state_due")
    op.execute("DROP INDEX IF EXISTS ix_batches_org_state")

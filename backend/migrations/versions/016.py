"""Immutable STIX 2.1 snapshots. Forward only, safe to reapply."""

from alembic import op

revision = "016"
down_revision = "015"


def upgrade():
    from app.stix import install

    install(op.get_bind())


def downgrade():
    raise NotImplementedError("Forward-only migration")

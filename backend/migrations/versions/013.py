"""Correlation V4 configuration (settings.correlations) and analyst
false-positive suppressions (row level security)."""

from alembic import op
from app.schema_v10 import install_013

revision = "013"
down_revision = "012"


def upgrade():
    install_013(op.get_bind())
    op.execute("GRANT SELECT, INSERT, UPDATE ON suppressions TO shield")
    op.execute("GRANT USAGE ON SEQUENCE suppressions_id_seq TO shield")


def downgrade():
    op.execute("DROP TABLE suppressions")
    op.execute("ALTER TABLE settings DROP COLUMN correlations")

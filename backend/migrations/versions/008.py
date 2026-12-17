from alembic import op
from app.factor import factors

revision = "008"
down_revision = "007"


def upgrade():
    factors.create(op.get_bind())
    op.execute("GRANT SELECT,INSERT,UPDATE ON factors TO shield")

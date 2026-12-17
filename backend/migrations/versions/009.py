from alembic import op
from app.recovery import codes

revision = "009"
down_revision = "008"


def upgrade():
    codes.create(op.get_bind())
    op.execute("GRANT SELECT, INSERT, DELETE ON recovery_codes TO shield")
    op.execute("GRANT DELETE ON factors TO shield")

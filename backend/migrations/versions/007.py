from alembic import op
from app.insights import rebuild

revision = "007"
down_revision = "006"


def upgrade():
    rebuild(op.get_bind())

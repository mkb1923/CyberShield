from alembic import op
from app.insights import meta

revision = "006"
down_revision = "005"


def upgrade():
    meta.create_all(op.get_bind())
    op.execute("GRANT SELECT, INSERT ON insights TO shield")

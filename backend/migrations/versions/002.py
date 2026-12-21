from alembic import op

revision = "002"
down_revision = "001"


def upgrade():
    op.execute("GRANT UPDATE (expires) ON sessions TO shield")

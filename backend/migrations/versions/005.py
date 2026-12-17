from alembic import op
from app.schema_v5 import install

revision = "005"
down_revision = "004"


def upgrade():
    install(op.get_bind())
    op.execute("GRANT SELECT, INSERT, UPDATE ON incidents TO shield")
    op.execute("GRANT SELECT, INSERT ON incident_history, notifications TO shield")
    op.execute("GRANT UPDATE (seen) ON notifications TO shield")
    op.execute(
        "GRANT USAGE ON SEQUENCE incident_history_id_seq, notifications_id_seq TO shield"
    )

from alembic import op
from app.schema_v3 import meta

revision = "003"
down_revision = "002"


def upgrade():
    meta.create_all(op.get_bind())
    op.execute(
        "GRANT SELECT, INSERT, UPDATE ON ingestion_batches, ingestion_keys, raw_logs TO shield"
    )
    op.execute("GRANT DELETE ON ingestion_batches TO shield")
    op.execute("GRANT SELECT, INSERT ON events TO shield")
    op.execute("GRANT USAGE ON SEQUENCE raw_logs_id_seq TO shield")

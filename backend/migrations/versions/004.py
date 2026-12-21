from alembic import op
from app.schema_v4 import install

revision = "004"
down_revision = "003"


def upgrade():
    install(op.get_bind())
    op.execute("GRANT SELECT, INSERT ON rule_versions, alert_events, alerts TO shield")
    op.execute("GRANT UPDATE ON alerts TO shield")
    op.execute("GRANT USAGE ON SEQUENCE alerts_id_seq TO shield")

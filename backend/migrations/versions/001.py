from alembic import op
from app.schema_v1 import meta, settings

revision = "001"
down_revision = None


def upgrade():
    c = op.get_bind()
    meta.create_all(c)
    c.execute(settings.insert().values(id=1, retention_days=90))
    op.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    op.execute("GRANT SELECT, INSERT, UPDATE ON users TO shield")
    op.execute("GRANT SELECT, INSERT, DELETE ON sessions TO shield")
    op.execute("GRANT SELECT, UPDATE ON settings TO shield")
    op.execute("GRANT SELECT, INSERT ON audit_log TO shield")
    op.execute("GRANT USAGE ON SEQUENCE audit_log_id_seq TO shield")

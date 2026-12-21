"""SOC rollup tables (hourly event, source-IP and failure-entity aggregates)
with row level security, back-filled from existing events per organization.
"""

from alembic import op
from app.schema_v10 import install_012

revision = "012"
down_revision = "011"


def upgrade():
    bind = op.get_bind()
    install_012(bind)
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON event_rollup, ip_rollup, "
        "entity_rollup, rollup_state TO shield"
    )
    if bind.dialect.name == "postgresql":
        from app import rollup
        from app.tenancy import scope, use

        orgs = [x for (x,) in bind.exec_driver_sql("SELECT id FROM organizations")]
        for org in orgs:
            with scope(org):
                use(bind, org)
                rollup.rebuild(bind, org)
        use(bind, 0)


def downgrade():
    op.execute("DROP TABLE event_rollup, ip_rollup, entity_rollup, rollup_state")

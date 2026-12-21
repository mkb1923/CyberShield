"""Enterprise detection, incidents, intelligence, response and observability.

Additive only: new tables, nullable columns and indexes. Existing rows are
preserved and back-filled with explainability fields.
"""

from alembic import op
from app.schema_v8 import install

revision = "008"
down_revision = "007"


def upgrade():
    install(op.get_bind())
    op.execute(
        "GRANT SELECT, INSERT, UPDATE ON assets, iocs, incident_evidence, "
        "response_policies, response_actions, ip_restrictions, heartbeats TO shield"
    )
    op.execute("GRANT DELETE ON assets TO shield")
    op.execute("GRANT UPDATE ON ingestion_batches, settings TO shield")
    op.execute(
        "GRANT USAGE ON SEQUENCE assets_id_seq, iocs_id_seq, incident_evidence_id_seq, "
        "response_policies_id_seq, response_actions_id_seq, ip_restrictions_id_seq TO shield"
    )

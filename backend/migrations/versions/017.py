"""Tenant risk observations and file indicator types."""

from alembic import op

revision = "017"
down_revision = "016"


def upgrade():
    c = op.get_bind()
    c.exec_driver_sql("""
    ALTER TABLE settings ADD COLUMN IF NOT EXISTS hash_exempt jsonb NOT NULL DEFAULT '[]';
    ALTER TABLE settings ADD COLUMN IF NOT EXISTS attack_catalog jsonb;
    ALTER TABLE iocs DROP CONSTRAINT IF EXISTS iocs_kind_check;
    ALTER TABLE iocs ADD CONSTRAINT iocs_kind_check CHECK
      (kind IN ('ip','network','domain','url','user_agent','account','md5','sha1','sha256'));
    CREATE TABLE IF NOT EXISTS risk_observations(
      id bigserial PRIMARY KEY,
      org_id integer NOT NULL DEFAULT cs_org() REFERENCES organizations(id),
      observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      alert_id integer NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
      score smallint NOT NULL CHECK(score BETWEEN 0 AND 100),
      factors jsonb NOT NULL,
      entities jsonb NOT NULL
    );
    CREATE INDEX IF NOT EXISTS risk_time ON risk_observations(org_id,observed_at DESC,id DESC);
    CREATE INDEX IF NOT EXISTS risk_alert ON risk_observations(org_id,alert_id,id DESC);
    CREATE INDEX IF NOT EXISTS risk_entities ON risk_observations USING gin(entities);
    ALTER TABLE risk_observations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE risk_observations FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation ON risk_observations;
    CREATE POLICY tenant_isolation ON risk_observations USING(org_id=cs_org())
      WITH CHECK(org_id=cs_org() AND EXISTS(SELECT 1 FROM alerts WHERE alerts.id=alert_id AND alerts.org_id=cs_org()));
    GRANT SELECT,INSERT,DELETE ON risk_observations TO shield;
    GRANT USAGE ON SEQUENCE risk_observations_id_seq TO shield;
    """)


def downgrade():
    raise NotImplementedError("Forward-only migration")

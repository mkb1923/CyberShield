"""Tamper-evident audit log: a SHA-256 hash chain maintained by the database.

Every audit row gets ``chain_seq``, ``prev_hash`` and ``hash`` from a
SECURITY DEFINER trigger, so the application role can neither choose nor
skip chain values. Each organization has its own chain (records without an
organization form chain 0), so per-organization retention removes a prefix
of one chain only. Rows are linked in the order the trigger runs (serialised
by a row lock on that chain's ``audit_chain_head`` row), not in id order,
which keeps the chain correct under concurrent inserts. Existing rows are
chained in id order. ``cs_audit_verify(org)`` recomputes one chain and
reports the first broken link; it returns no audit content.

The chain detects modification, deletion or reordering of stored rows. An
attacker with the database owner role can still rebuild the whole chain;
record the head hash outside the database (``python -m app.maintenance
audit-verify``) to detect that as well.
"""

from alembic import op

revision = "010"
down_revision = "009"

ROW_TEXT = """concat_ws('|', row_id, to_char(row_at AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US'), row_actor, row_action, row_target, row_ip, row_status,
    row_request_id, coalesce(row_org_id::text, ''), coalesce(row_category, ''),
    coalesce(row_resource, ''), coalesce(row_changes::text, ''))"""
HASH_ARGS = """r.id, r.at, r.actor, r.action, r.target, r.ip, r.status,
                r.request_id, r.org_id, r.category, r.resource, r.changes"""
NEW_HASH_ARGS = """NEW.id, NEW.at, NEW.actor, NEW.action, NEW.target, NEW.ip, NEW.status,
                             NEW.request_id, NEW.org_id, NEW.category, NEW.resource, NEW.changes"""


def upgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(
        "ALTER TABLE audit_log ADD COLUMN chain_seq bigint, "
        "ADD COLUMN prev_hash char(64), ADD COLUMN hash char(64)"
    )
    op.execute(
        "CREATE TABLE audit_chain_head (org int PRIMARY KEY, "
        "seq bigint NOT NULL, hash char(64) NOT NULL)"
    )
    op.execute(f"""
        CREATE FUNCTION cs_audit_hash(row_id integer, row_at timestamptz,
          row_actor text, row_action text, row_target text, row_ip text,
          row_status integer, row_request_id text, row_org_id integer,
          row_category text, row_resource text, row_changes json, prev text)
        RETURNS text LANGUAGE sql IMMUTABLE AS $$
          SELECT encode(sha256(convert_to(prev || '|' || {ROW_TEXT}, 'UTF8')), 'hex')
        $$""")
    genesis = "repeat('0', 64)"
    # Chain the existing history in id order.
    op.execute(f"""
        DO $$
        DECLARE r record; o int; prev text; n bigint;
        BEGIN
          FOR o IN SELECT DISTINCT coalesce(org_id, 0) FROM audit_log LOOP
            prev := {genesis}; n := 0;
            FOR r IN SELECT * FROM audit_log WHERE coalesce(org_id, 0) = o
                     ORDER BY id LOOP
              n := n + 1;
              UPDATE audit_log SET chain_seq = n, prev_hash = prev,
                     hash = cs_audit_hash({HASH_ARGS}, prev) WHERE id = r.id;
              prev := cs_audit_hash({HASH_ARGS}, prev);
            END LOOP;
            INSERT INTO audit_chain_head VALUES (o, n, prev);
          END LOOP;
        END $$""")
    op.execute(
        "CREATE UNIQUE INDEX ix_audit_chain ON audit_log "
        "((coalesce(org_id, 0)), chain_seq)"
    )
    op.execute(f"""
        CREATE FUNCTION cs_audit_chain() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
        DECLARE h audit_chain_head; o int := coalesce(NEW.org_id, 0);
        BEGIN
          INSERT INTO audit_chain_head VALUES (o, 0, {genesis})
            ON CONFLICT (org) DO NOTHING;
          SELECT * INTO h FROM audit_chain_head WHERE org = o FOR UPDATE;
          NEW.chain_seq := h.seq + 1;
          NEW.prev_hash := h.hash;
          NEW.hash := cs_audit_hash({NEW_HASH_ARGS}, h.hash);
          UPDATE audit_chain_head SET seq = NEW.chain_seq, hash = NEW.hash
            WHERE org = o;
          RETURN NEW;
        END $$""")
    op.execute(
        "CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION cs_audit_chain()"
    )
    # Retention removes a prefix of the chain; verification starts at the
    # oldest remaining row, so that stays valid. Any other change, deletion
    # in the middle or at the end, or reordering is reported.
    op.execute(f"""
        CREATE FUNCTION cs_audit_verify(p_org int, OUT checked bigint,
                                        OUT broken_at bigint, OUT head char(64),
                                        OUT first_seq bigint)
        LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
        DECLARE r record; prev text; expected_seq bigint;
        BEGIN
          checked := 0; broken_at := NULL;
          SELECT a.chain_seq, a.prev_hash INTO first_seq, prev
            FROM audit_log a WHERE coalesce(a.org_id, 0) = p_org
            ORDER BY a.chain_seq LIMIT 1;
          expected_seq := first_seq;
          FOR r IN SELECT * FROM audit_log WHERE coalesce(org_id, 0) = p_org
                   ORDER BY chain_seq LOOP
            IF r.chain_seq IS DISTINCT FROM expected_seq
               OR r.prev_hash IS DISTINCT FROM prev
               OR r.hash IS DISTINCT FROM cs_audit_hash({HASH_ARGS}, prev) THEN
              broken_at := coalesce(r.chain_seq, -1);
              EXIT;
            END IF;
            prev := r.hash; expected_seq := expected_seq + 1; checked := checked + 1;
          END LOOP;
          SELECT h.hash INTO head FROM audit_chain_head h WHERE h.org = p_org;
          IF broken_at IS NULL AND prev IS DISTINCT FROM head
             AND checked > 0 THEN
            broken_at := expected_seq;  -- rows removed from the end
          END IF;
        END $$""")
    op.execute("REVOKE ALL ON FUNCTION cs_audit_verify(int) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION cs_audit_verify(int) TO shield")
    op.execute("REVOKE ALL ON audit_chain_head FROM PUBLIC")


def downgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("DROP TRIGGER IF EXISTS audit_chain ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS cs_audit_chain()")
    op.execute("DROP FUNCTION IF EXISTS cs_audit_verify(int)")
    op.execute(
        "DROP FUNCTION IF EXISTS cs_audit_hash(integer, timestamptz, text, text, text, text, integer, text, integer, text, text, json, text)"
    )
    op.execute("DROP TABLE IF EXISTS audit_chain_head")
    op.execute(
        "ALTER TABLE audit_log DROP COLUMN chain_seq, DROP COLUMN prev_hash, "
        "DROP COLUMN hash"
    )

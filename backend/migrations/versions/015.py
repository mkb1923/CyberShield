"""Track committed raw inserts alongside rollups under existing tenant RLS."""

from alembic import op

revision = "015"
down_revision = "014"


def upgrade():
    # Serialize the backfill with writers. All trigger functions run with
    # the caller's rights. No grants, RLS policies or roles change.
    op.execute("LOCK TABLE events IN SHARE ROW EXCLUSIVE MODE")
    op.execute("ALTER TABLE rollup_state ADD COLUMN raw_events bigint")
    op.execute("""
        UPDATE rollup_state s SET raw_events =
            (SELECT count(*) FROM events e WHERE e.org_id = s.org_id)
    """)
    op.execute("""
        CREATE FUNCTION cs_rollup_seed() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            UPDATE public.rollup_state SET raw_events =
                (SELECT count(*) FROM public.events WHERE org_id = NEW.org_id)
            WHERE org_id = NEW.org_id;
            RETURN NULL;
        END $$
    """)
    # AFTER INSERT does not fire for the UPDATE arm of an upsert. Only
    # initial creation and rebuild need a full recount.
    op.execute("""
        CREATE TRIGGER cs_rollup_seed AFTER INSERT ON rollup_state
        FOR EACH ROW EXECUTE FUNCTION cs_rollup_seed()
    """)
    op.execute("""
        CREATE FUNCTION cs_rollup_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            -- Also serialize the first writer for a previously empty tenant.
            INSERT INTO public.rollup_state AS s (org_id, events, raw_events)
            SELECT org_id, 0, count(*) FROM added GROUP BY org_id ORDER BY org_id
            ON CONFLICT (org_id) DO UPDATE
            SET raw_events = s.raw_events + EXCLUDED.raw_events;
            RETURN NULL;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER cs_rollup_insert AFTER INSERT ON events
        REFERENCING NEW TABLE AS added
        FOR EACH STATEMENT EXECUTE FUNCTION cs_rollup_insert()
    """)
    # NULL means the aggregate contents may be wrong even at equal counts.
    # Subsequent inserts preserve that marker until a rebuild.
    op.execute("""
        CREATE FUNCTION cs_rollup_invalidate() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'TRUNCATE' THEN
                UPDATE public.rollup_state SET raw_events = NULL;
            ELSE
                UPDATE public.rollup_state SET raw_events = NULL
                WHERE org_id IN (SELECT org_id FROM changed);
            END IF;
            RETURN NULL;
        END $$
    """)
    for name, action, transition in (
        ("delete", "DELETE", "OLD"),
        ("old", "UPDATE", "OLD"),
        ("new", "UPDATE", "NEW"),
    ):
        op.execute(f"""
            CREATE TRIGGER cs_rollup_{name} AFTER {action} ON events
            REFERENCING {transition} TABLE AS changed
            FOR EACH STATEMENT EXECUTE FUNCTION cs_rollup_invalidate()
        """)
    op.execute("""
        CREATE TRIGGER cs_rollup_truncate AFTER TRUNCATE ON events
        FOR EACH STATEMENT EXECUTE FUNCTION cs_rollup_invalidate()
    """)


def downgrade():
    for name in ("insert", "delete", "old", "new", "truncate"):
        op.execute(f"DROP TRIGGER cs_rollup_{name} ON events")
    op.execute("DROP TRIGGER cs_rollup_seed ON rollup_state")
    for name in ("seed", "insert", "invalidate"):
        op.execute(f"DROP FUNCTION cs_rollup_{name}()")
    op.execute("ALTER TABLE rollup_state DROP COLUMN raw_events")

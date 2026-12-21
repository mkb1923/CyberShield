"""Fail closed on inconsistent PostgreSQL stamps. Never infer a new revision."""

from alembic.util import CommandError

from . import schema_v8, schema_v9, schema_v10


def validate(c, revision):
    if revision is not None and (len(revision) != 3 or not revision.isdecimal()):
        raise CommandError("Unknown CyberShield revision. Check the migration history.")
    version = int(revision or 0)
    columns = set(
        c.exec_driver_sql("""
        SELECT table_name, column_name FROM information_schema.columns
        WHERE table_schema = 'public'
    """)
        .tuples()
        .all()
    )
    tables = {t for t, _ in columns}
    missing = []

    def require(table, *names):
        if table not in tables:
            missing.append(table)
        else:
            missing.extend(f"{table}.{n}" for n in names if (table, n) not in columns)

    if not version and tables.intersection(
        {"users", "audit_log", "settings", "events"}
    ):
        missing.append("existing application tables without an Alembic revision")
    for start, table, column in [
        (8, "ingestion_batches", "idempotency"),
        (9, "audit_log", "org_id"),
        (10, "audit_log", "chain_seq"),
        (11, "users", "mfa_enabled"),
    ]:
        if version < start and (table, column) in columns:
            missing.append(f"{table}.{column} already present before {start:03}")
    if version:
        require(
            "audit_log",
            "id",
            "at",
            "actor",
            "action",
            "target",
            "ip",
            "status",
            "request_id",
        )
        require("users", "id")
        require("settings", "id")
    for start, schema in [(8, schema_v8), (9, schema_v9), (11, schema_v10)]:
        if version >= start:
            for table in schema.meta.tables.values():
                require(table.name, *table.c.keys())
            for table, added in schema.ADDED.items():
                require(table, *(col.name for col in added))
    tenants = set()
    if version >= 9:
        tenants.update(schema_v9.TENANT)
        if not c.exec_driver_sql(
            "SELECT to_regprocedure('public.cs_org()') IS NOT NULL"
        ).scalar():
            missing.append("cs_org()")
    if version >= 10:
        require("audit_log", "chain_seq", "prev_hash", "hash")
        require("audit_chain_head", "org", "seq", "hash")
        if not c.exec_driver_sql("""
            SELECT to_regprocedure('public.cs_audit_verify(integer)') IS NOT NULL
              AND to_regprocedure('public.cs_audit_hash(integer,timestamptz,text,text,text,text,integer,text,integer,text,text,json,text)') IS NOT NULL
              AND EXISTS (SELECT FROM pg_trigger WHERE tgrelid=to_regclass('public.audit_log')
                          AND tgname='audit_chain' AND tgenabled IN ('O','A')
                          AND tgfoid=to_regprocedure('public.cs_audit_chain()'))
        """).scalar():
            missing.append("active migration 010 scalar audit functions/trigger")
    if version >= 11 and "recovery_codes" in tables:
        if ("recovery_codes", "id") not in columns or not c.exec_driver_sql("""
            SELECT pg_get_serial_sequence('public.recovery_codes', 'id') IS NOT NULL
                AND EXISTS (SELECT FROM pg_constraint
                    WHERE conrelid='public.recovery_codes'::regclass
                      AND contype='u' AND pg_get_constraintdef(oid)='UNIQUE (code_hash)')
                AND EXISTS (SELECT FROM information_schema.columns
                    WHERE table_schema='public' AND table_name='recovery_codes'
                      AND column_name='code_hash' AND is_nullable='NO'
                      AND character_maximum_length=64)
        """).scalar():
            missing.append("011 recovery_codes sequence and unique hash constraint")
    if version >= 12:
        from .rollup import TABLES

        tenants.update(TABLES)
    if version >= 13:
        tenants.add("suppressions")
        require("settings", "correlations")
    if version >= 14:
        from . import governance

        tenants.update(governance.TABLES)
        require("settings", "governance")
        require("incident_evidence", "category")
    if version >= 15:
        require("rollup_state", "raw_events")
    if version >= 16:
        tenants.add("stix_objects")
        require("stix_objects", "oid")
    if version >= 17:
        tenants.add("risk_observations")
        require("settings", "hash_exempt", "attack_catalog")
        require(
            "risk_observations",
            "id",
            "observed_at",
            "alert_id",
            "score",
            "entities",
            "factors",
        )
        if not c.exec_driver_sql("""SELECT to_regclass('public.risk_entities') IS NOT NULL
            AND to_regclass('public.risk_time') IS NOT NULL AND to_regclass('public.risk_alert') IS NOT NULL
            AND EXISTS(SELECT FROM pg_constraint WHERE conrelid='iocs'::regclass AND conname='iocs_kind_check'
                AND position('sha256' in pg_get_constraintdef(oid))>0)""").scalar():
            missing.append("017 indexes or hash constraint")
    if tenants:
        protected = set(
            c.exec_driver_sql("""
            SELECT relname FROM pg_class JOIN pg_policy ON polrelid=pg_class.oid
            WHERE relnamespace='public'::regnamespace AND relrowsecurity
              AND relforcerowsecurity AND polname='tenant_isolation'
        """).scalars()
        )
        for table in sorted(tenants):
            require(table, "org_id")
            if table not in protected:
                missing.append(table + " forced tenant RLS")
    if missing:
        raise CommandError(
            f"Schema mismatch at {revision or 'base'}: {', '.join(missing)}. "
            "Stop writers, back up and compare an isolated restore with the matching "
            "migration history. Restore missing changes under review. Do not stamp or replay blindly."
        )
    if version < 11 and "recovery_codes" in tables:
        raise CommandError(
            "Pre-011 recovery_codes already exists. Preserve MFA and all rows. "
            "On an isolated restore inspect schema, dependencies, grants and code usage. "
            "Only archive a verified empty table after review. Populated tables need "
            "a validated code-preserving conversion before upgrade."
        )

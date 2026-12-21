from alembic import context
from app.db import connect
from app.migration_checks import validate
from alembic.util import CommandError
from pathlib import Path
from psycopg import sql

with connect(True).begin() as c:
    if not c.exec_driver_sql("SELECT pg_try_advisory_xact_lock(729138011)").scalar():
        raise CommandError(
            "Another CyberShield migration is running. Retry after it finishes."
        )
    c.exec_driver_sql("SET LOCAL lock_timeout = '15s'")
    context.configure(connection=c)
    migration = context.get_context()
    validate(c, migration.get_current_revision())
    role = c.exec_driver_sql(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname='shield'"
    ).scalar()
    if role:
        raise CommandError(
            "The shield role bypasses tenant RLS. Review its privileges before startup."
        )
    if role is None:
        if migration.get_current_revision():
            raise CommandError(
                "Missing shield role on existing database. Restore the original role and grants."
            )
        password = Path("/client/shield").read_text().strip()
        if not password:
            raise CommandError("Empty shield credential. Check the client volume.")
        driver = c.connection.driver_connection
        verifier = driver.pgconn.encrypt_password(
            password.encode(), b"shield", b"scram-sha-256"
        )
        with driver.cursor() as cursor:
            cursor.execute(
                sql.SQL("CREATE ROLE shield LOGIN PASSWORD {}").format(
                    sql.Literal(verifier.decode())
                )
            )
    with context.begin_transaction():
        context.run_migrations()
        validate(c, migration.get_current_revision())

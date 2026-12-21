from alembic import context
from app.db import connect
from pathlib import Path
from psycopg import sql

with connect(True).begin() as c:
    if not c.exec_driver_sql("SELECT 1 FROM pg_roles WHERE rolname='shield'").scalar():
        password = Path("/client/shield").read_text().strip()
        c.exec_driver_sql(
            sql.SQL("CREATE ROLE shield LOGIN PASSWORD {}")
            .format(sql.Literal(password))
            .as_string(c.connection.driver_connection)
        )
    context.configure(connection=c)
    with context.begin_transaction():
        context.run_migrations()

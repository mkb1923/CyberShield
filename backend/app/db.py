import os
from pathlib import Path
import sqlalchemy as sa
from sqlalchemy import event

from .tenancy import install_hooks


def connect(owner=False):
    if os.getenv("TEST_DB"):
        engine = sa.create_engine(os.environ["TEST_DB"])
        role = os.getenv("TEST_DB_ROLE")
        if role and not owner and engine.dialect.name == "postgresql":
            # Tests connect as the cluster owner and drop to the app role so
            # that row level security applies exactly as in production.
            @event.listens_for(engine, "connect")
            def _role(dbapi, _):
                with dbapi.cursor() as cur:
                    cur.execute(f'SET ROLE "{role}"')
                dbapi.commit()

        return engine if owner else install_hooks(engine)
    role = "postgres" if owner else "shield"
    engine = sa.create_engine(
        sa.URL.create(
            "postgresql+psycopg",
            username=role,
            password=Path("/keys/" + role).read_text().strip(),
            host=os.getenv("DB_HOST", "db"),
            database="shield",
        ),
        pool_pre_ping=True,
    )
    return engine if owner else install_hooks(engine)


def insert_rows(c, statement, rows):
    """Insert uniform batches without bypassing RLS or the caller's transaction."""
    if not rows:
        return
    if c.dialect.name != "postgresql" or len(rows) == 1:
        c.execute(statement, rows)
        return
    # Parallel arrays have one element per row, including NULLs. This keeps
    # parameter count independent of batch size and supports ON CONFLICT.
    names = list(rows[0])
    columns = [
        sa.func.unnest(
            sa.bindparam(
                "batch_" + name,
                [row[name] for row in rows],
                type_=sa.ARRAY(statement.table.c[name].type),
            )
        )
        for name in names
    ]
    c.execute(statement.from_select(names, sa.select(*columns)))

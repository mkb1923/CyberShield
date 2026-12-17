import os
from pathlib import Path
import sqlalchemy as sa


def connect(owner=False):
    if os.getenv("TEST_DB"):
        return sa.create_engine(os.environ["TEST_DB"])
    role = "postgres" if owner else "shield"
    return sa.create_engine(
        sa.URL.create(
            "postgresql+psycopg",
            username=role,
            password=Path("/keys/" + role).read_text().strip(),
            host="db",
            database="shield",
        ),
        pool_pre_ping=True,
    )

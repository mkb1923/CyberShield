import sqlalchemy as sa
from .schema_v4 import alerts

meta = sa.MetaData()
C = sa.Column
T = sa.DateTime(timezone=True)
cases = sa.Table(
    "incidents",
    meta,
    C("id", sa.ForeignKey(alerts.c.id, ondelete="CASCADE"), primary_key=True),
    C("first_seen", T, nullable=False),
    C("last_seen", T, nullable=False),
    C("groups", sa.JSON, nullable=False),
    C("status", sa.String, nullable=False, server_default="open"),
    C("owner", sa.String),
    C("updated", T, server_default=sa.func.now(), nullable=False),
)


def install(c):
    meta.create_all(c)
    for a in c.execute(sa.select(alerts)):
        c.execute(
            cases.insert().values(
                id=a.id,
                groups=[[a.dimension, a.group_key]],
                first_seen=a.occurred_at,
                last_seen=a.occurred_at,
            )
        )


history = sa.Table(
    "incident_history",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("incident", sa.ForeignKey(cases.c.id, ondelete="CASCADE"), index=True),
    C("actor", sa.String),
    C("detail", sa.String),
    C("at", T, server_default=sa.func.now()),
)
notices = sa.Table(
    "notifications",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("incident", sa.ForeignKey(cases.c.id, ondelete="CASCADE"), index=True),
    C("recipient", sa.String, index=True),
    C("message", sa.String),
    C("seen", T),
    C("at", T, server_default=sa.func.now()),
)


def notify(c, aid, message):
    from .schema_v1 import users

    c.execute(
        notices.insert().from_select(
            ["incident", "recipient", "message"],
            sa.select(sa.literal(aid), users.c.id, sa.literal(message)).where(
                users.c.active
            ),
        )
    )

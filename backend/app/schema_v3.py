import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, INET

meta = sa.MetaData()
C = sa.Column
T = sa.DateTime(timezone=True)
S = sa.String
keys = sa.Table(
    "ingestion_keys",
    meta,
    C("digest", S, primary_key=True),
    C("kind", S),
    C("expires", T),
    C("revoked", T),
)
b = sa.Table(
    "ingestion_batches",
    meta,
    C("id", S, primary_key=True),
    C("kind", S),
    C("zone", S),
    C("reference", T),
    C("received", T, index=True),
    C("total", sa.Integer),
    C("errors", sa.Integer, default=0),
    C("state", S, index=True, default="queued"),
    C("attempts", sa.Integer, default=0),
    C("due", T),
)
r = sa.Table(
    "raw_logs",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("batch", sa.ForeignKey(b.c.id, ondelete="CASCADE"), nullable=False),
    C("line", sa.Integer),
    C("raw", sa.Text),
    C("error", S),
    sa.UniqueConstraint("batch", "line"),
)
e = sa.Table(
    "events",
    meta,
    C(
        "raw_id",
        sa.ForeignKey(r.c.id, ondelete="CASCADE"),
        primary_key=True,
        autoincrement=False,
    ),
    C("occurred_at", T, index=True),
    C("src_ip", S().with_variant(INET(), "postgresql")),
    C("account", S),
    C("host", S),
    C("action", S),
    C("outcome", S),
    C("attributes", sa.JSON().with_variant(JSONB(), "postgresql")),
)
sa.Index("ip_time", e.c.src_ip, e.c.occurred_at)
sa.Index("account_time", e.c.account, e.c.occurred_at)

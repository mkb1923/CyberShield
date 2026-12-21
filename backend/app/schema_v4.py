import sqlalchemy as sa
from .schema_v3 import e

meta = sa.MetaData()
C = sa.Column
S = sa.String
versions = sa.Table(
    "rule_versions",
    meta,
    C("version", sa.Integer, primary_key=True, autoincrement=False),
    C("config", sa.JSON, nullable=False),
)
defaults = dict(
    window_seconds=300,
    failures=10,
    distinct_accounts=5,
    brute_weight=50,
    spray_weight=60,
    success_weight=75,
)
alerts = sa.Table(
    "alerts",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("version", sa.ForeignKey(versions.c.version)),
    C("rule", S),
    C("dimension", S),
    C("group_key", S),
    C("anchor", sa.ForeignKey(e.c.raw_id, ondelete="CASCADE")),
    C("occurred_at", sa.DateTime(timezone=True), index=True),
    C("observed", sa.BigInteger),
    C("threshold", sa.Integer),
    C("score", sa.Integer),
    C("severity", S),
    C("risk", sa.JSON),
    sa.UniqueConstraint("version", "rule", "dimension", "anchor"),
)
links = sa.Table(
    "alert_events",
    meta,
    C("alert_id", sa.ForeignKey(alerts.c.id, ondelete="CASCADE"), primary_key=True),
    C("raw_id", sa.ForeignKey(e.c.raw_id, ondelete="CASCADE"), primary_key=True),
)


def install(c):
    meta.create_all(c)
    c.execute(versions.insert().values(version=1, config=defaults))

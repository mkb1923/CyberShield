import sqlalchemy as sa
from .factor import factors

codes = sa.Table(
    "recovery_codes",
    factors.metadata,
    sa.Column(
        "uid",
        sa.String,
        sa.ForeignKey("factors.uid", ondelete="CASCADE"),
        primary_key=True,
    ),
    sa.Column("digest", sa.String(64), primary_key=True),
)

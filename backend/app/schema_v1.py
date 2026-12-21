"""Immutable schema snapshot for revision 001."""

import sqlalchemy as sa

meta = sa.MetaData()
users = sa.Table(
    "users",
    meta,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("name", sa.String(50), unique=True, nullable=False),
    sa.Column("password_hash", sa.String, nullable=False),
    sa.Column("role", sa.String, nullable=False),
    sa.Column("active", sa.Boolean, nullable=False),
    sa.CheckConstraint("role in ('Admin','Analyst','Viewer')"),
)
sessions = sa.Table(
    "sessions",
    meta,
    sa.Column("digest", sa.String, primary_key=True),
    sa.Column("user_id", sa.ForeignKey("users.id"), nullable=False, index=True),
    sa.Column("expires", sa.BigInteger, nullable=False, index=True),
)
audit = sa.Table(
    "audit_log",
    meta,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("at", sa.DateTime(timezone=True), nullable=False, index=True),
    sa.Column("actor", sa.String, nullable=False),
    sa.Column("action", sa.String, nullable=False),
    sa.Column("target", sa.String, nullable=False),
    sa.Column("ip", sa.String, nullable=False),
    sa.Column("status", sa.Integer, nullable=False),
    sa.Column("request_id", sa.String, nullable=False),
)
settings = sa.Table(
    "settings",
    meta,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("retention_days", sa.Integer, nullable=False),
    sa.CheckConstraint("retention_days between 1 and 3650"),
)

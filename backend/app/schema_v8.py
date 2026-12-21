"""Schema revision 008: enterprise detection, incident, intelligence,
response and observability tables.

``meta`` holds the tables created by this revision. ``ext`` describes the
columns this revision adds to older tables; it is never passed to
``create_all``. Older snapshot modules stay untouched so that historical
migrations keep creating exactly the schema they created before.
"""

import sqlalchemy as sa
from .schema_v1 import settings as settings_v1
from .schema_v3 import b as batches_v3, e
from .schema_v4 import alerts as alerts_v4
from .schema_v5 import cases as cases_v5, history as history_v5

meta = sa.MetaData()
ext = sa.MetaData()
C = sa.Column
S = sa.String
T = sa.DateTime(timezone=True)
J = sa.JSON

ADDED = {
    "alerts": [
        C("category", S(40)),
        C("confidence", sa.Integer),
        C("risk_score", sa.Integer),
        C("context", J),
        C("details", J),
        C("detected_at", T),
        C("duplicates", sa.Integer, server_default="0"),
    ],
    "incidents": [
        C("title", S(200)),
        C("severity", S(20)),
        C("severity_override", S(20)),
        C("risk", sa.Integer),
        C("parent", sa.Integer),
        C("resolution", sa.Text),
        C("created_by", S(60)),
        C("kind", S(20), server_default="auto"),
        C("reopened", sa.Integer, server_default="0"),
        C("alert_count", sa.Integer, server_default="1"),
        C("closed_at", T),
        C("verdict", S(30)),
    ],
    "incident_history": [C("kind", S(20))],
    "ingestion_batches": [
        C("processed", T),
        C("idempotency", S(100)),
    ],
    "settings": [
        C("dry_run", sa.Boolean, server_default=sa.true()),
        C("protected_networks", J),
    ],
}


def _extend(old):
    cols = [c._copy() for c in old.columns]
    return sa.Table(old.name, ext, *cols, *[c._copy() for c in ADDED[old.name]])


alerts = _extend(alerts_v4)
cases = _extend(cases_v5)
batches = _extend(batches_v3)
settings = _extend(settings_v1)
history = _extend(history_v5)

assets = sa.Table(
    "assets",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("kind", S(20), nullable=False),
    C("value", S(255), nullable=False),
    C("criticality", S(20), nullable=False),
    C("label", S(100)),
    C("created_at", T, server_default=sa.func.now()),
    sa.UniqueConstraint("kind", "value"),
    sa.CheckConstraint("kind in ('host','account','ip','network')"),
    sa.CheckConstraint("criticality in ('low','medium','high','critical')"),
)
iocs = sa.Table(
    "iocs",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("kind", S(20), nullable=False),
    C("value", S(512), nullable=False),
    C("provenance", S(20), nullable=False),
    C("source", S(100), nullable=False),
    C("confidence", sa.Integer, nullable=False),
    C("severity", S(20), nullable=False),
    C("description", S(500)),
    C("active", sa.Boolean, nullable=False, server_default=sa.true()),
    C("created_by", S(60)),
    C("created_at", T, server_default=sa.func.now()),
    C("expires", T),
    C("hits", sa.Integer, nullable=False, server_default="0"),
    C("last_seen", T),
    sa.UniqueConstraint("kind", "value", "source"),
    sa.CheckConstraint(
        "kind in ('ip','network','domain','url','user_agent','account')"
    ),
    sa.CheckConstraint("provenance in ('verified','heuristic')"),
)
evidence = sa.Table(
    "incident_evidence",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("incident", sa.ForeignKey(cases_v5.c.id, ondelete="CASCADE"), index=True),
    C("kind", S(20), nullable=False),
    C("raw_id", sa.ForeignKey(e.c.raw_id, ondelete="SET NULL")),
    C("label", S(200), nullable=False),
    C("content", sa.Text),
    C("added_by", S(60)),
    C("added_at", T, server_default=sa.func.now()),
    C("removed_by", S(60)),
    C("removed_at", T),
)
policies = sa.Table(
    "response_policies",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("name", S(100), nullable=False, unique=True),
    C("enabled", sa.Boolean, nullable=False),
    C("action", S(40), nullable=False),
    C("min_severity", S(20), nullable=False),
    C("min_confidence", sa.Integer, nullable=False, server_default="0"),
    C("rules", J, nullable=False),
    C("updated_by", S(60)),
    C("updated_at", T, server_default=sa.func.now()),
)
actions = sa.Table(
    "response_actions",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("policy", sa.ForeignKey(policies.c.id, ondelete="SET NULL")),
    C("alert", sa.ForeignKey(alerts_v4.c.id, ondelete="CASCADE"), index=True),
    C("incident", sa.Integer, index=True),
    C("action", S(40), nullable=False),
    C("target", S(255)),
    C("status", S(30), nullable=False, index=True),
    C("dry_run", sa.Boolean, nullable=False),
    C("reason", S(500)),
    C("requested_by", S(60)),
    C("requested_at", T, server_default=sa.func.now()),
    C("decided_by", S(60)),
    C("decided_at", T),
    C("result", J),
    sa.UniqueConstraint("policy", "alert", "action"),
)
restrictions = sa.Table(
    "ip_restrictions",
    meta,
    C("id", sa.Integer, primary_key=True),
    C("value", S(64), nullable=False, index=True),
    C("reason", S(500)),
    C("action", sa.ForeignKey(actions.c.id, ondelete="SET NULL")),
    C("created_by", S(60)),
    C("created_at", T, server_default=sa.func.now()),
    C("expires", T, nullable=False),
    C("revoked_by", S(60)),
    C("revoked_at", T),
)
heartbeats = sa.Table(
    "heartbeats",
    meta,
    C("service", S(40), primary_key=True),
    C("at", T, nullable=False),
    C("detail", J),
)

DEFAULT_POLICIES = [
    dict(
        name="Kritik alarm bildirimi",
        enabled=True,
        action="notify_admins",
        min_severity="Kritik",
        min_confidence=0,
        rules=[],
    ),
    dict(
        name="Şüpheli IP işaretleme",
        enabled=True,
        action="flag_ip",
        min_severity="Yüksek",
        min_confidence=70,
        rules=[],
    ),
    dict(
        name="Geçici IP kısıtlaması önerisi",
        enabled=True,
        action="restrict_ip",
        min_severity="Kritik",
        min_confidence=80,
        rules=[],
    ),
    dict(
        name="Hesap koruma önerisi",
        enabled=True,
        action="protect_account",
        min_severity="Kritik",
        min_confidence=80,
        rules=["success_after_failures", "credential_stuffing"],
    ),
    dict(
        name="İnceleme raporu",
        enabled=True,
        action="generate_report",
        min_severity="Yüksek",
        min_confidence=0,
        rules=[],
    ),
]


def _add_column(c, table, col):
    ddl = col.type.compile(dialect=c.dialect)
    default = ""
    if col.server_default is not None:
        arg = col.server_default.arg
        if hasattr(arg, "compile"):
            arg = str(arg.compile(dialect=c.dialect))
        elif not str(arg).isdigit():
            arg = "'" + str(arg).replace("'", "''") + "'"
        default = f" DEFAULT {arg}"
    c.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col.name} {ddl}{default}")


INDEXES = [
    ("ix_alerts_rule_key", "alerts", "rule, dimension, group_key"),
    ("ix_alert_events_raw", "alert_events", "raw_id"),
    ("ix_incidents_status_updated", "incidents", "status, updated"),
    ("ix_incidents_last_seen", "incidents", "last_seen"),
    ("ix_incidents_parent", "incidents", "parent"),
    ("ix_batches_state_due", "ingestion_batches", "state, due"),
    ("ix_events_action_time", "events", "action, occurred_at"),
    ("ix_notifications_recipient_seen", "notifications", "recipient, seen"),
    ("ix_audit_actor", "audit_log", "actor"),
]


def install(c):
    from .catalog import confidence, describe

    meta.create_all(c)
    for table, cols in ADDED.items():
        for col in cols:
            _add_column(c, table, col)
    for name, table, cols in INDEXES:
        c.exec_driver_sql(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({cols})")
    c.exec_driver_sql(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_batches_idempotency "
        "ON ingestion_batches (idempotency)"
    )
    c.execute(
        settings.update().values(
            dry_run=True, protected_networks=["127.0.0.0/8", "::1/128"]
        )
    )
    # Backfill explainability fields for alerts raised before revision 008.
    for a in c.execute(sa.select(alerts)).all():
        c.execute(
            alerts.update()
            .where(alerts.c.id == a.id)
            .values(
                category=describe(a.rule)["category"],
                confidence=confidence(a.rule, a.observed, a.threshold),
                risk_score=a.score,
                detected_at=a.occurred_at,
                duplicates=0,
                details=dict(
                    explanation=f"{a.dimension} {a.group_key}: {a.observed} gözlem, eşik {a.threshold}",
                    backfilled=True,
                ),
            )
        )
    for row in c.execute(
        sa.select(
            cases.c.id,
            alerts.c.rule,
            alerts.c.group_key,
            alerts.c.severity,
            alerts.c.score,
        ).select_from(cases.join(alerts, cases.c.id == alerts.c.id))
    ).all():
        c.execute(
            cases.update()
            .where(cases.c.id == row.id)
            .values(
                title=f"{describe(row.rule)['title']} · {row.group_key}"[:200],
                severity=row.severity,
                risk=row.score,
                kind="auto",
                alert_count=1,
                reopened=0,
            )
        )
    c.execute(policies.insert(), DEFAULT_POLICIES)

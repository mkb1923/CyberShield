"""Append-only score changes. The parent incident is resolved when queried."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from fastapi import Query, HTTPException
from typing import Literal
from .schema_v8 import cases, alerts
from .util import aware

table = sa.table(
    "risk_observations",
    sa.column("id"),
    sa.column("alert_id"),
    sa.column("observed_at"),
    sa.column("score"),
    sa.column("factors", JSONB),
    sa.column("entities", JSONB),
)


def record(c, aid, score, factors, entities, asset):
    if c.dialect.name != "postgresql":
        return
    keys = {d + ":" + k for d, k in entities if d in ("src_ip", "account", "host")}
    if asset:
        keys.add("asset:" + str(asset.id))
    if not keys:
        return
    keys = sorted(keys)
    last = c.execute(
        sa.select(table.c.score, table.c.entities)
        .where(table.c.alert_id == aid)
        .order_by(table.c.id.desc())
        .limit(1)
    ).first()
    if last and last.score == score and last.entities == keys:
        return
    c.execute(
        table.insert().values(alert_id=aid, score=score, factors=factors, entities=keys)
    )


def register(m):
    @m.app.get("/api/risk/history")
    def history(
        kind: Literal["src_ip", "account", "host", "asset"],
        value: str = Query(min_length=1, max_length=255),
    ):
        from .risk import current

        with m.db.connect() as c:
            if c.dialect.name != "postgresql":
                raise HTTPException(501, "PostgreSQL")
            c.exec_driver_sql("SET LOCAL statement_timeout = '3s'")
            rows = c.execute(
                sa.select(
                    table,
                    sa.func.coalesce(cases.c.parent, cases.c.id).label("incident"),
                    alerts.c.rule,
                )
                .select_from(
                    table.join(cases, cases.c.id == table.c.alert_id).join(
                        alerts, alerts.c.id == table.c.alert_id
                    )
                )
                .where(table.c.entities.contains([kind + ":" + value.lower()]))
                .order_by(table.c.observed_at.desc(), table.c.id.desc())
                .limit(101)
            ).all()
            items = []
            for x in reversed(rows[:100]):
                items.append(
                    dict(
                        at=aware(x.observed_at),
                        alert=x.alert_id,
                        incident=x.incident,
                        rule=x.rule,
                        score=x.score,
                        factors=x.factors,
                        decayed=current(
                            dict(risk_score=x.score, occurred_at=x.observed_at)
                        )["score"],
                    )
                )
            return dict(items=items, truncated=len(rows) > 100)

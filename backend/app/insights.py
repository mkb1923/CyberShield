import json
import os
import sqlalchemy as sa
from .schema_v3 import e
from .schema_v4 import links, alerts

meta = sa.MetaData()
ins = sa.Table(
    "insights",
    meta,
    sa.Column(
        "raw_id",
        sa.ForeignKey(e.c.raw_id, ondelete="CASCADE"),
        primary_key=True,
        autoincrement=False,
    ),
    sa.Column("location", sa.String),
    sa.Column("reputation", sa.Integer),
    sa.Column("score", sa.Float),
    sa.Column("reason", sa.String),
    sa.Column("training", sa.Integer),
)


def lookup(ip, feed):
    data = feed.get(ip, {})
    if not isinstance(data, dict):
        return None, None
    loc = data.get("location")
    risk = data.get("risk")
    return (
        loc[:100] if isinstance(loc, str) and loc else None,
        risk if type(risk) is int and 0 <= risk <= 10 else None,
    )


def analyze(db):
    """Analyse one hour of new events for the current organization, or for
    every organization (each in its own isolation scope) when none is set."""
    from .tenancy import ORG

    if ORG.get() > 0:
        with db.begin() as c:
            return analyze_hour(c, alerting=True)
    return bool(analyze_all(db))


def analyze_all(db):
    from .tenancy import org_ids, scope

    busy = []
    for org in org_ids(db):
        with scope(org), db.begin() as c:
            if analyze_hour(c, alerting=True):
                busy.append(org)
    return busy


def rebuild(c):
    # Keep historical enrichment even when the feed has changed.
    previous = {r.raw_id: (r.location, r.reputation) for r in c.execute(sa.select(ins))}
    if previous:
        c.execute(ins.delete())
        while analyze_hour(c, previous):
            pass


def lock_alerts(c, ids):
    """Lock alerts for a risk update. FOR NO KEY UPDATE in id order: the
    worker links new events to these alerts at the same time (the foreign
    key check takes FOR KEY SHARE), which must not wait on this lock, or the
    two transactions can deadlock. The worker also updates alerts while it
    holds the detection lock (480034); taking that lock first orders the two
    writers, so they cannot wait on each other's alert rows."""
    if c.dialect.name == "postgresql":
        c.execute(sa.text("SELECT pg_advisory_xact_lock(480034)"))
    return c.execute(
        sa.select(alerts)
        .where(alerts.c.id.in_(ids))
        .order_by(alerts.c.id)
        .with_for_update(key_share=True)
    ).all()


def analyze_hour(c, previous=None, alerting=False):
    fields = [e.c.raw_id, e.c.occurred_at, e.c.src_ip]
    fresh = c.execute(
        sa.select(*fields)
        .outerjoin(ins)
        .where(ins.c.raw_id.is_(None))
        .order_by(e.c.occurred_at, e.c.raw_id)
        .limit(1000)
    ).all()
    if not fresh:
        return False
    old = c.execute(
        sa.select(*fields)
        .where(
            sa.tuple_(e.c.occurred_at, e.c.raw_id)
            < (fresh[0].occurred_at, fresh[0].raw_id)
        )
        .order_by(e.c.occurred_at.desc(), e.c.raw_id.desc())
        .limit(10000)
    ).all()
    # Separate hours so a historical import can bootstrap its own baseline.
    first_hour = fresh[0].occurred_at.replace(minute=0, second=0, microsecond=0)
    fresh = [
        x
        for x in fresh
        if x.occurred_at.replace(minute=0, second=0, microsecond=0) == first_hour
    ]
    import pandas as pd
    import numpy as np

    feed = json.loads(os.getenv("IP_FEED", "") or "{}")
    frame = pd.DataFrame(list(reversed(old)) + fresh, columns=["id", "time", "ip"])
    frame.ip = frame.ip.fillna("").astype(str)
    geo = [
        (previous or {}).get(key, lookup(ip, feed))
        for key, ip in zip(frame.id, frame.ip)
    ]
    frame["location"] = [g[0] for g in geo]
    frame["hour"] = pd.to_datetime(frame.time, utc=True).dt.floor("h")
    groups = frame.groupby(["hour", "ip"], sort=True)
    buckets = groups.size().rename("volume").reset_index()
    buckets["location"] = groups.location.first().values
    cut = frame.hour.iloc[len(old)]
    train = buckets.hour < cut
    n = int(train.sum())
    counts = buckets.location[train].value_counts()
    hours = buckets.hour[train].dt.hour.value_counts()
    history = buckets.volume[train]
    median = history.median() if n else 0
    scores = [None] * len(buckets)
    if n >= 48:
        from sklearn.ensemble import IsolationForest

        # Equal-frequency hours should be indistinguishable.
        features = pd.DataFrame(
            dict(
                hour_frequency=buckets.hour.dt.hour.map(hours).fillna(0) / n
                if len(hours) < 24 or hours.max() > 2 * hours.min()
                else 1 / 24,
                volume=np.log1p(buckets.volume),
                location_frequency=buckets.location.map(counts).fillna(0) / n,
            )
        )
        # Trees cannot extrapolate beyond a constant training range.
        limit = max(5, 3 * median, history.quantile(0.99) * 1.5)
        margin = np.zeros(len(buckets))
        if features[train].nunique().max() > 1:
            model = IsolationForest(random_state=42, n_estimators=64).fit(
                features[train]
            )
            rarity = -model.score_samples(features)
            margin = rarity - np.quantile(rarity[train], 0.99) - 0.02
        scores = (
            np.maximum(margin, buckets.volume.to_numpy() / limit - 1).round(5).tolist()
        )
    results = {}
    flagged = []
    for i, row in buckets[~train].iterrows():
        loc = (
            f" · Konum geçmişi {counts.get(row.location, 0)}/{n}"
            if row.location
            else ""
        )
        reason = f"{row.hour.hour:02}:00 UTC · Bu saatte geçmiş {hours.get(row.hour.hour, 0)}/{n} · IP hacmi {row.volume}, geçmiş medyan {median:g}{loc}"
        results[row.hour, row.ip] = (scores[i], reason)
        if scores[i] is not None and scores[i] > 0:
            flagged.append((row.hour, row.ip, int(row.volume), scores[i], reason))
    values = []
    for i, row in enumerate(frame.iloc[len(old) :].itertuples(), len(old)):
        score, reason = results[row.hour, row.ip]
        values.append(
            dict(
                raw_id=row.id,
                location=geo[i][0],
                reputation=geo[i][1],
                score=score,
                reason=reason,
                training=n,
            )
        )
    c.execute(ins.insert(), values)
    affected = sa.select(links.c.alert_id).where(
        links.c.raw_id.in_([v["raw_id"] for v in values])
    )
    for a in lock_alerts(c, affected):
        rep, score = c.execute(
            sa.select(sa.func.max(ins.c.reputation), sa.func.max(ins.c.score))
            .select_from(links.join(ins, links.c.raw_id == ins.c.raw_id))
            .where(links.c.alert_id == a.id)
        ).one()
        anomaly = None if score is None else 10 if score > 0 else 0
        risk = dict(a.risk, version=2, ip_reputation=rep, anomaly=anomaly)
        total = min(100, risk["weight"] + risk["excess"] + (rep or 0) + (anomaly or 0))
        c.execute(
            alerts.update()
            .where(alerts.c.id == a.id)
            .values(
                score=total,
                risk=risk,
                severity=["Düşük", "Orta", "Yüksek", "Kritik"][min(3, total // 25)],
            )
        )
        if alerting:
            from .engine import touch
            from .risk import assess

            assess(c, a.id)
            touch(c, a.id)
    if alerting and flagged:
        from .engine import anomaly_alerts

        fresh_frame = frame.iloc[len(old) :]
        found = []
        for hour, ip, volume, score, reason in flagged:
            ids = fresh_frame.id[(fresh_frame.hour == hour) & (fresh_frame.ip == ip)]
            found.append((ip, [int(x) for x in ids], volume, score, reason))
        anomaly_alerts(c, found)
    return True

"""Explainable contextual risk scoring (risk model v3).

risk = detection score
       + confidence adjustment   (confidence − 75) / 5, range −15 … +5
       + asset importance        low 0 · medium +5 · high +10 · critical +15
       + history                 +3 per earlier alert on the same entities
                                 within 30 days, at most +10
       + correlation             +5 per other rule in the same incident,
                                 at most +10
       + watchlist               +5 when a heuristic (unverified) indicator
                                 matches the source
       − recency (read time)     0 ≤ 24 h · −5 ≤ 7 d · −10 ≤ 30 d · −20 older

The result is clamped to 0–100. Categories: Düşük 0–24, Orta 25–49,
Yüksek 50–74, Kritik 75–100. Every component is stored with a sentence that
explains it, so the UI never shows an unexplained number.
"""

from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network

import sqlalchemy as sa

from .catalog import severity
from .schema_v3 import e
from .schema_v4 import links
from .schema_v8 import alerts, assets, cases, iocs

VERSION = 3
CRITICALITY = dict(low=0, medium=5, high=10, critical=15)
CATEGORIES = [
    (75, "critical", "Kritik"),
    (50, "high", "Yüksek"),
    (25, "medium", "Orta"),
    (0, "low", "Düşük"),
]


def category(score):
    for floor, key, label in CATEGORIES:
        if score >= floor:
            return dict(key=key, label=label)


def aware(v):
    return v.replace(tzinfo=timezone.utc) if v is not None and v.tzinfo is None else v


def alert_entities(c, a):
    ents = {(d, str(k).lower()) for d, k in [[a.dimension, a.group_key]]}
    for ip, account, host in c.execute(
        sa.select(e.c.src_ip, e.c.account, e.c.host)
        .join(links, links.c.raw_id == e.c.raw_id)
        .where(links.c.alert_id == a.id)
        .distinct()
        .limit(200)
    ):
        if ip:
            ents.add(("src_ip", str(ip).lower()))
        if account:
            ents.add(("account", account.lower()))
        if host:
            ents.add(("host", host.lower()))
    return ents


def asset_match(c, ents):
    best = None
    rows = c.execute(sa.select(assets)).all()
    for row in rows:
        v = row.value.lower()
        hit = False
        if row.kind == "account":
            hit = ("account", v) in ents
        elif row.kind == "host":
            hit = ("host", v) in ents
        elif row.kind in ("ip", "network"):
            try:
                net = ip_network(v, strict=False)
            except ValueError:
                continue
            for d, k in ents:
                if d != "src_ip":
                    continue
                try:
                    addr = ip_address(k)
                except ValueError:
                    continue
                if addr.version == net.version and addr in net:
                    hit = True
        if hit and (
            best is None or CRITICALITY[row.criticality] > CRITICALITY[best.criticality]
        ):
            best = row
    return best


def assess(c, aid):
    a = c.execute(sa.select(alerts).where(alerts.c.id == aid)).one()
    ents = alert_entities(c, a)
    base = int(a.score or 0)
    conf = int(a.confidence if a.confidence is not None else 75)
    comps = [
        dict(
            factor="detection",
            value=base,
            text=f"Tespit puanı {base}: kural ağırlığı {a.risk.get('weight', '?') if a.risk else '?'}, eşik aşımı ve istihbarat/anomali katkıları.",
        )
    ]
    adj = round((conf - 75) / 5)
    comps.append(
        dict(
            factor="confidence",
            value=adj,
            text=f"Güven %{conf}: {'+' if adj >= 0 else ''}{adj} düzeltme.",
        )
    )
    asset = asset_match(c, ents)
    if asset:
        v = CRITICALITY[asset.criticality]
        comps.append(
            dict(
                factor="asset",
                value=v,
                text=f"Varlık önemi: {asset.kind} {asset.value} ({asset.label or asset.criticality}) · {asset.criticality}.",
            )
        )
    else:
        comps.append(
            dict(factor="asset", value=0, text="Kayıtlı kritik varlık eşleşmedi.")
        )
    first = aware(a.detected_at or a.occurred_at)
    since = first - timedelta(days=30)
    prior = 0
    for other in c.execute(
        sa.select(alerts.c.id, alerts.c.dimension, alerts.c.group_key)
        .where(
            alerts.c.id != a.id,
            alerts.c.occurred_at >= since,
            alerts.c.id < a.id,
            alerts.c.group_key.in_([k for _, k in ents] + [a.group_key]),
        )
        .limit(100)
    ):
        if (other.dimension, str(other.group_key).lower()) in ents:
            prior += 1
    h = min(10, 3 * prior)
    comps.append(
        dict(
            factor="history",
            value=h,
            text=f"Aynı varlıklar için son 30 günde {prior} önceki alarm.",
        )
    )
    parent = c.scalar(sa.select(cases.c.parent).where(cases.c.id == a.id)) or a.id
    rules = set(
        c.scalars(
            sa.select(alerts.c.rule)
            .join(cases, cases.c.id == alerts.c.id)
            .where(sa.or_(cases.c.id == parent, cases.c.parent == parent))
        )
    )
    others = len(rules - {a.rule})
    corr = min(10, 5 * others)
    comps.append(
        dict(
            factor="correlation",
            value=corr,
            text=f"Aynı vakada {others} farklı kural daha tetiklendi.",
        )
    )
    ips = [k for d, k in ents if d == "src_ip"]
    watch = 0
    if ips:
        now = datetime.now(timezone.utc)
        if c.scalar(
            sa.select(iocs.c.id)
            .where(
                iocs.c.active,
                iocs.c.provenance == "heuristic",
                iocs.c.kind == "ip",
                iocs.c.value.in_(ips),
                sa.or_(iocs.c.expires.is_(None), iocs.c.expires > now),
            )
            .limit(1)
        ):
            watch = 5
    if watch:
        comps.append(
            dict(
                factor="watchlist",
                value=watch,
                text="Kaynak IP, CyberShield izleme listesinde (doğrulanmamış, sezgisel).",
            )
        )
    if a.rule == "corr_baseline_shift" and "anomaly_score" in (a.details or {}):
        from .correlation import config

        weight = config(c).behavior_weight
        score = a.details["anomaly_score"]
        coverage = a.details["coverage_pct"]
        comps.append(
            dict(
                factor="behavior",
                value=round(weight * score * coverage / 10000),
                text=f"Davranış sapması {score}/100 × veri kapsamı %{coverage} × ağırlık {weight}.",
                weight=weight,
                anomaly_score=score,
                coverage_pct=coverage,
            )
        )
    total = max(0, min(100, sum(x["value"] for x in comps)))
    context = dict(version=VERSION, components=comps, stored=total)
    c.execute(
        alerts.update()
        .where(alerts.c.id == aid)
        .values(risk_score=total, context=context)
    )
    from .risk_history import record

    record(c, aid, total, comps, ents, asset)
    return total


def current(row, now=None):
    """Apply the recency factor at read time and return the full breakdown."""
    now = now or datetime.now(timezone.utc)
    ctx = row.get("context") or {}
    stored = row.get("risk_score")
    if stored is None:
        stored = row.get("score") or 0
    last = aware(row.get("last_seen") or row.get("occurred_at"))
    age = (now - last) if last else timedelta(0)
    if age <= timedelta(hours=24):
        decay, text = 0, "Son etkinlik 24 saat içinde."
    elif age <= timedelta(days=7):
        decay, text = -5, "Son etkinlik 1–7 gün önce."
    elif age <= timedelta(days=30):
        decay, text = -10, "Son etkinlik 7–30 gün önce."
    else:
        decay, text = -20, "Son etkinlik 30 günden eski."
    comps = list(
        ctx.get("components")
        or [dict(factor="detection", value=stored, text="Tespit puanı.")]
    )
    comps.append(dict(factor="recency", value=decay, text=text))
    score = max(0, min(100, int(stored) + decay))
    return dict(
        score=score,
        category=category(score),
        severity=severity(score),
        components=comps,
        version=VERSION,
    )

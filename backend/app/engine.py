"""Detection engine extensions (revision 008).

Adds web attack signatures, windowed request analytics, distributed
credential stuffing, new-source logins and verified IOC matches on top of the
authentication rules in ``detection.py``. Every detector writes through
``raise_alert`` which suppresses duplicates into the active incident of the
same rule and entity, scores the alert, correlates it with related incidents
and evaluates response policies.
"""

import logging
import re
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from itertools import groupby
from ipaddress import ip_address, ip_network
from urllib.parse import unquote_plus

import sqlalchemy as sa

from .catalog import TERMINAL, confidence, describe, rank, severity
from .schema_v3 import b, e, r
from .schema_v4 import links
from .schema_v5 import notify
from .schema_v8 import alerts, cases, history, iocs

log = logging.getLogger("cybershield.engine")
EVIDENCE_CAP = 500
AUTH = ("login", "4624", "4625", "vpn_login")


def aware(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# --------------------------------------------------------------------------
# Web attack signatures. Each signature carries a signal weight; a request is
# flagged only when the summed weight of one category reaches
# ``web_min_signal`` so that a single weak indicator does not raise an alert.
# --------------------------------------------------------------------------
SIGNATURES = {
    "sql_injection": [
        (r"\bunion\b[\s(]+(all\s+)?select\b", 40, "UNION SELECT"),
        (r"'\s*(or|and)\s*'?\w*'?\s*=\s*'?\w*", 35, "Mantıksal totoloji (' OR 1=1)"),
        (r"\b(or|and)\s+\d+\s*=\s*\d+", 20, "Sayısal totoloji"),
        (
            r"[;']\s*(drop|delete|insert|update|alter|truncate)\s+(table|from|into)\b",
            40,
            "Yığılmış DDL/DML ifadesi",
        ),
        (
            r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay\s",
            35,
            "Zaman tabanlı enjeksiyon",
        ),
        (
            r"information_schema|pg_catalog|sysobjects|sqlite_master",
            30,
            "Katalog sorgusu",
        ),
        (r"'\s*(--|#|/\*)", 20, "Tırnak sonrası yorum"),
        (
            r"\b(extractvalue|updatexml|load_file|into\s+outfile)\b",
            35,
            "Hata/dosya fonksiyonu",
        ),
        (r"\bselect\b.+\bfrom\b", 15, "SELECT ... FROM"),
    ],
    "xss": [
        (r"<\s*script\b", 40, "<script> etiketi"),
        (
            r"<[^>]*\bon(error|load|mouseover|focus|click|toggle)\s*=",
            35,
            "Olay işleyici özniteliği",
        ),
        (r"javascript\s*:", 30, "javascript: şeması"),
        (r"<\s*(img|svg|iframe|body|object|embed|details)\b", 15, "Etkin HTML etiketi"),
        (
            r"document\.(cookie|domain)|\balert\s*\(|\bprompt\s*\(",
            15,
            "Betik API çağrısı",
        ),
    ],
    "path_traversal": [
        (r"(\.\./|\.\.\\){2,}", 35, "Çoklu ../ dizisi"),
        (r"(\.\./|\.\.\\)", 10, "Tek ../ dizisi"),
        (
            r"/etc/(passwd|shadow|hosts)\b|c:\\windows|boot\.ini|win\.ini",
            40,
            "Sistem dosyası hedefi",
        ),
        (r"/proc/self/(environ|cmdline)", 35, "Süreç bilgisi hedefi"),
    ],
}
ENCODED_TRAVERSAL = re.compile(r"%2e%2e|%252e|\.\.%2f|%c0%ae|\.\.%5c", re.I)
COMPILED = {
    k: [(re.compile(p, re.I | re.S), w, n) for p, w, n in v]
    for k, v in SIGNATURES.items()
}
SENSITIVE = re.compile(
    r"(/\.env\b|/\.git/|/\.svn/|/\.aws/|/\.ssh/|/wp-login\.php|/wp-admin|/xmlrpc\.php|"
    r"/phpmyadmin|/server-status|/actuator|/config\.php|/cgi-bin/|/hnap1|/boaform|"
    r"\.bak$|\.sql$|/backup)",
    re.I,
)


def target(attrs):
    """Return the request target of a web event, or None."""
    if not isinstance(attrs, dict):
        return None
    req = attrs.get("request")
    if isinstance(req, str) and req:
        parts = req.split()
        return parts[1] if len(parts) >= 2 else parts[0]
    for key in ("url", "uri", "path"):
        value = attrs.get(key)
        if isinstance(value, str) and value:
            q = attrs.get("query")
            return value + ("?" + q if isinstance(q, str) and q else "")
    return None


def normalize(text):
    out = text[:8192]
    for _ in range(2):
        decoded = unquote_plus(out)
        if decoded == out:
            break
        out = decoded
    out = re.sub(r"/\*.*?\*/", " ", out)
    return re.sub(r"\s+", " ", out).lower()


def inspect(text):
    """Score a request target against the signature table.

    Returns ``{category: (signal, [signature names])}`` for categories with any
    hit. Pure function; used by the detector and by unit tests.
    """
    hits = {}
    clean = normalize(text)
    for category, sigs in COMPILED.items():
        names = []
        signal = 0
        for rx, weight, name in sigs:
            if rx.search(clean):
                names.append(name)
                signal += weight
        if category == "path_traversal" and ENCODED_TRAVERSAL.search(text):
            names.append("Kodlanmış ../ dizisi")
            signal += 25
        if names:
            hits[category] = (signal, names)
    return hits


# --------------------------------------------------------------------------
# Alert writer with duplicate suppression
# --------------------------------------------------------------------------
def score_for(weight, observed, threshold, bonus=0):
    return int(max(0, min(100, weight + min(10, max(0, observed - threshold)) + bonus)))


def raise_alert(
    c,
    rules,
    version,
    rule,
    dimension,
    key,
    ids,
    observed,
    threshold,
    weight,
    conf,
    details,
    bonus=0,
    accumulate=False,
    extra_groups=(),
):
    """Create or extend an alert. Returns (alert_id, created) or None.

    Duplicate suppression: while an incident for the same rule and entity is
    not resolved or closed, new matches extend that alert (``duplicates`` is
    incremented) instead of creating a new one. Events already linked to any
    alert of this rule are ignored, so reprocessing is idempotent.
    """
    if rule in getattr(rules, "disabled", ()):
        return None
    from .correlation import suppressed

    if suppressed(c, rule, dimension, key):
        return None
    ids = sorted(set(ids))
    if not ids:
        return None
    key = str(key)[:255]
    known = set(
        c.scalars(
            sa.select(links.c.raw_id)
            .join(alerts, alerts.c.id == links.c.alert_id)
            .where(alerts.c.rule == rule, links.c.raw_id.in_(ids))
        )
    )
    new = [i for i in ids if i not in known]
    if not new:
        return None
    if getattr(rules, "context_scoring", 0):
        from . import auth_context

        points, factors = auth_context.assess(c, rule, new)
        if factors:
            bonus += points
            details = dict(details, context=factors, context_points=points)
    times = c.execute(
        sa.select(sa.func.min(e.c.occurred_at), sa.func.max(e.c.occurred_at)).where(
            e.c.raw_id.in_(new)
        )
    ).one()
    first, last = aware(times[0]), aware(times[1])
    now = datetime.now(timezone.utc)
    active = c.execute(
        sa.select(alerts, cases.c.first_seen, cases.c.last_seen)
        .join(cases, cases.c.id == alerts.c.id)
        .where(
            alerts.c.rule == rule,
            alerts.c.dimension == dimension,
            alerts.c.group_key == key,
            cases.c.status.not_in(TERMINAL),
        )
        .order_by(alerts.c.id.desc())
        .limit(1)
    ).first()
    if active:
        aid = active.id
        c.execute(links.insert(), [dict(alert_id=aid, raw_id=i) for i in new])
        merged = dict(active.details or {})
        samples = (merged.get("samples") or []) + (details.get("samples") or [])
        merged.update(details)
        merged["samples"] = samples[-10:]
        sigs = set(active.details.get("signatures", []) if active.details else [])
        merged["signatures"] = sorted(sigs | set(details.get("signatures", [])))
        if accumulate:
            observed = int(active.observed or 0) + len(new)
        else:
            observed = max(int(active.observed or 0), int(observed))
        score = max(
            int(active.score or 0), score_for(weight, observed, threshold, bonus)
        )
        c.execute(
            alerts.update()
            .where(alerts.c.id == aid)
            .values(
                observed=observed,
                occurred_at=max(aware(active.occurred_at), last),
                score=score,
                severity=severity(score),
                confidence=max(int(active.confidence or 0), conf),
                details=merged,
                duplicates=(active.duplicates or 0) + 1,
            )
        )
        c.execute(
            cases.update()
            .where(cases.c.id == aid)
            .values(
                first_seen=min(aware(active.first_seen), first),
                last_seen=max(aware(active.last_seen), last),
                updated=sa.func.now(),
            )
        )
        finish(c, aid, rules, created=False)
        return aid, False
    anchor = new[-1]
    if c.scalar(
        sa.select(alerts.c.id).where(
            alerts.c.version == version,
            alerts.c.rule == rule,
            alerts.c.dimension == dimension,
            alerts.c.anchor == anchor,
        )
    ):
        return None
    score = score_for(weight, observed, threshold, bonus)
    aid = c.execute(
        alerts.insert().values(
            version=version,
            rule=rule,
            dimension=dimension,
            group_key=key,
            anchor=anchor,
            occurred_at=last,
            observed=int(observed),
            threshold=int(threshold),
            score=score,
            severity=severity(score),
            risk=dict(
                version=1,
                weight=weight,
                excess=score - weight - bonus,
                ip_reputation=None,
                anomaly=None,
                bonus=bonus,
            ),
            category=describe(rule)["category"],
            confidence=conf,
            details=details,
            detected_at=now,
            duplicates=0,
        )
    ).inserted_primary_key[0]
    c.execute(links.insert(), [dict(alert_id=aid, raw_id=i) for i in new])
    c.execute(
        cases.insert().values(
            id=aid,
            first_seen=first,
            last_seen=last,
            groups=[[dimension, key]] + [list(g) for g in extra_groups],
            status="open",
            updated=sa.func.now(),
            title=f"{describe(rule)['title']} · {key}"[:200],
            severity=severity(score),
            kind="auto",
            alert_count=1,
            reopened=0,
        )
    )
    notify(c, aid, f"Yeni alarm · {rule}")
    finish(c, aid, rules, created=True)
    return aid, True


def finish(c, aid, rules, created):
    from .risk import assess
    from .response import evaluate

    assess(c, aid)
    if created:
        correlate(c, aid, rules.correlation_seconds if rules else 3600)
    touch(c, aid)
    evaluate(c, aid)


def after_auth(c, created, touched, rules):
    """Enrich alerts written by the authentication rules in detection.py."""
    from .detection import Rules, current

    if not touched and not created:
        return
    if rules is None:
        rules = Rules(**current(c).config)
    now = datetime.now(timezone.utc)
    for aid in dict.fromkeys(created + touched):
        a = c.execute(sa.select(alerts).where(alerts.c.id == aid)).one()
        label = "IP" if a.dimension == "src_ip" else "Hesap"
        if a.rule == "password_spraying":
            text = f"IP {a.group_key}: {rules.window_seconds} sn penceresinde {a.observed} farklı hesapta başarısız giriş (eşik {a.threshold})."
        elif a.rule == "success_after_failures":
            text = f"{label} {a.group_key}: {a.observed} başarısız denemeden sonra başarılı giriş (eşik {a.threshold})."
        else:
            text = f"{label} {a.group_key}: {rules.window_seconds} sn penceresinde en az {a.threshold}, toplam {a.observed} başarısız giriş."
        details = dict(
            a.details or {}, explanation=text, window_seconds=rules.window_seconds
        )
        values = dict(
            category=describe(a.rule)["category"],
            confidence=confidence(a.rule, a.observed, a.threshold),
            details=details,
        )
        if aid in created:
            values.update(detected_at=now, duplicates=0)
            c.execute(
                cases.update()
                .where(cases.c.id == aid)
                .values(
                    title=f"{describe(a.rule)['title']} · {a.group_key}"[:200],
                    kind="auto",
                    reopened=0,
                    alert_count=1,
                    severity=a.severity,
                )
            )
        else:
            values["duplicates"] = (a.duplicates or 0) + 1
        c.execute(alerts.update().where(alerts.c.id == aid).values(**values))
        finish(c, aid, rules, created=aid in created)


# --------------------------------------------------------------------------
# Correlation and incident roll-up
# --------------------------------------------------------------------------
def entities(c, ids):
    """Entity set ({(dimension, value)}) for the given incident ids."""
    out = {}
    for row in c.execute(
        sa.select(cases.c.id, cases.c.parent, cases.c.groups).where(
            sa.or_(cases.c.id.in_(ids), cases.c.parent.in_(ids))
        )
    ):
        top = row.parent or row.id
        for d, k in row.groups or []:
            if d in ("src_ip", "account", "host"):
                out.setdefault(top, set()).add((d, str(k).lower()))
    return out


def correlate(c, aid, window):
    """Attach a new alert to an active incident that shares an entity."""
    row = c.execute(sa.select(cases).where(cases.c.id == aid)).one()
    if row.parent or not window:
        return None
    mine = entities(c, [aid]).get(aid, set())
    if not mine:
        return None
    since = aware(row.first_seen) - timedelta(seconds=window)
    candidates = list(
        c.scalars(
            sa.select(cases.c.id)
            .where(
                cases.c.id != aid,
                cases.c.parent.is_(None),
                cases.c.status.not_in(TERMINAL),
                cases.c.last_seen >= since,
                cases.c.first_seen <= aware(row.last_seen) + timedelta(seconds=window),
            )
            .order_by(cases.c.id)
            .limit(500)
        )
    )
    if not candidates:
        return None
    sets = entities(c, candidates)
    matched = [(cid, mine & sets.get(cid, set())) for cid in candidates]
    matched = [(cid, shared) for cid, shared in matched if shared]
    if not matched:
        return None
    cid = matched[0][0]
    parent = c.execute(sa.select(cases).where(cases.c.id == cid)).one()
    rule = c.scalar(sa.select(alerts.c.rule).where(alerts.c.id == aid))
    for other, shared in matched:
        names = ", ".join(f"{d}={k}" for d, k in sorted(shared))
        moved = [aid] if other == cid else [other]
        c.execute(
            cases.update()
            .where(sa.or_(cases.c.id.in_(moved), cases.c.parent.in_(moved)))
            .values(parent=cid, status=parent.status, owner=parent.owner)
        )
        text = (
            f"Alarm #{aid} ({describe(rule)['title']}) ilişkilendirildi · ortak varlık: {names}"
            if other == cid
            else f"Vaka #{other}, alarm #{aid} üzerinden birleştirildi · ortak varlık: {names}"
        )
        c.execute(
            history.insert().values(
                incident=cid, actor="cybershield", detail=text, kind="correlation"
            )
        )
    refresh(c, cid)
    return cid


def top(c, aid):
    parent = c.scalar(sa.select(cases.c.parent).where(cases.c.id == aid))
    return parent or aid


def touch(c, aid):
    refresh(c, top(c, aid))


def refresh(c, iid):
    """Recompute severity, risk, time range and alert count of an incident."""
    members = c.execute(
        sa.select(
            cases.c.id,
            cases.c.first_seen,
            cases.c.last_seen,
            alerts.c.severity,
            alerts.c.risk_score,
            alerts.c.score,
        )
        .join(alerts, alerts.c.id == cases.c.id)
        .where(sa.or_(cases.c.id == iid, cases.c.parent == iid))
    ).all()
    if not members:
        return
    inc = c.execute(sa.select(cases).where(cases.c.id == iid)).one()
    worst = max(members, key=lambda m: rank(m.severity)).severity
    c.execute(
        cases.update()
        .where(cases.c.id == iid)
        .values(
            severity=inc.severity_override or worst,
            risk=max(
                (m.risk_score if m.risk_score is not None else m.score) or 0
                for m in members
            ),
            first_seen=min(aware(m.first_seen) for m in members),
            last_seen=max(aware(m.last_seen) for m in members),
            alert_count=len(members),
        )
    )


# --------------------------------------------------------------------------
# Detectors
# --------------------------------------------------------------------------
def fresh_events(c, batch):
    return c.execute(
        sa.select(
            e.c.raw_id,
            e.c.occurred_at,
            e.c.src_ip,
            e.c.account,
            e.c.host,
            e.c.action,
            e.c.outcome,
            e.c.attributes,
            b.c.kind,
        )
        .select_from(e.join(r).join(b))
        .where(r.c.batch == batch)
        .order_by(e.c.occurred_at, e.c.raw_id)
    ).all()


def status_of(attrs):
    value = attrs.get("status") if isinstance(attrs, dict) else None
    return value if type(value) is int else None


def run(c, batch):
    from .detection import Rules, allowed, current

    version, config = current(c)
    rules = Rules(**config)
    exempt = allowed(rules)
    fresh = [x for x in fresh_events(c, batch) if not exempt(x.src_ip)]
    if not fresh:
        return []
    raised = []
    raised += web_attacks(c, rules, version, fresh)
    raised += web_windows(c, rules, version, fresh, exempt)
    raised += stuffing(c, rules, version, fresh, exempt)
    raised += new_source(c, rules, version, fresh)
    raised += ioc_matches(c, rules, version, fresh)
    from . import custom_rules, analytics

    raised += analytics.run(c, rules, version, fresh)
    raised += custom_rules.run(c, rules, version, [x.raw_id for x in fresh])
    from . import correlation

    raised += correlation.run(c, rules, version, fresh, raised)
    return [x for x in raised if x]


def web_attacks(c, rules, version, fresh):
    groups = {}
    for x in fresh:
        path = target(x.attributes)
        if not path:
            continue
        for category, (signal, names) in inspect(path).items():
            if signal < rules.web_min_signal:
                continue
            g = groups.setdefault(
                (category, str(x.src_ip or x.host or "unknown")),
                dict(
                    ids=[], signal=0, names=set(), samples=[], ok=0, statuses=Counter()
                ),
            )
            g["ids"].append(x.raw_id)
            g["signal"] = max(g["signal"], signal)
            g["names"].update(names)
            status = status_of(x.attributes)
            if status:
                g["statuses"][status] += 1
                g["ok"] += 200 <= status < 300
            if len(g["samples"]) < 5:
                g["samples"].append(path[:300])
    out = []
    for (category, key), g in groups.items():
        n = len(g["ids"])
        conf = min(
            95,
            35 + g["signal"] + (5 if n > 1 else 0) + (5 if len(g["names"]) > 1 else 0),
        )
        # A successful response to an exploit attempt is more urgent.
        bonus = 10 if g["ok"] and category != "xss" else 0
        text = (
            f"{key} kaynağından {n} istekte {describe(category)['title'].lower()} imzası "
            f"({', '.join(sorted(g['names']))}). Sinyal {g['signal']} ≥ eşik {rules.web_min_signal}."
        )
        if g["ok"]:
            text += f" {g['ok']} istek 2xx yanıt aldı; başarılı istismar olasılığını inceleyin."
        out.append(
            raise_alert(
                c,
                rules,
                version,
                category,
                "src_ip",
                key,
                g["ids"],
                n,
                1,
                rules.web_weight,
                conf,
                dict(
                    explanation=text,
                    signatures=sorted(g["names"]),
                    samples=g["samples"],
                    statuses={str(k): v for k, v in g["statuses"].items()},
                    signal=g["signal"],
                ),
                bonus=bonus,
                accumulate=True,
            )
        )
    return out


def window_max(rows, span, fresh_ids, measure=None):
    """Largest sliding window that ends on a fresh event.

    ``measure`` maps the window deque to a value (default: its length).
    Returns (value, rows_in_window).
    """
    best, best_rows = 0, []
    q = deque()
    for x in rows:
        q.append(x)
        while q and aware(q[0].occurred_at) < aware(x.occurred_at) - span:
            q.popleft()
        if x.raw_id not in fresh_ids:
            continue
        value = measure(q) if measure else len(q)
        if value > best:
            best, best_rows = value, list(q)
    return best, best_rows


def web_windows(c, rules, version, fresh, exempt):
    web = [x for x in fresh if x.src_ip and status_of(x.attributes) is not None]
    if not web:
        return []
    ips = {str(x.src_ip) for x in web}
    fresh_ids = {x.raw_id for x in web}
    span_req = timedelta(seconds=rules.request_window_seconds)
    span = timedelta(seconds=rules.window_seconds)
    wide = max(span_req, span)
    lo = min(aware(x.occurred_at) for x in web) - wide
    hi = max(aware(x.occurred_at) for x in web) + wide
    col = e.c.src_ip
    values = (
        [sa.cast(i, col.type) for i in ips]
        if c.dialect.name == "postgresql"
        else list(ips)
    )
    rows = c.execute(
        sa.select(e.c.raw_id, e.c.occurred_at, e.c.src_ip, e.c.attributes)
        .where(col.in_(values), e.c.occurred_at.between(lo, hi))
        .order_by(e.c.occurred_at, e.c.raw_id)
    ).all()
    per_ip = {}
    for x in rows:
        if status_of(x.attributes) is not None:
            per_ip.setdefault(str(x.src_ip), []).append(x)
    out = []
    for ip, seq in per_ip.items():
        if exempt(ip):
            continue
        n, win = window_max(seq, span_req, fresh_ids)
        if n >= rules.request_threshold:
            out.append(
                raise_alert(
                    c,
                    rules,
                    version,
                    "request_flood",
                    "src_ip",
                    ip,
                    [x.raw_id for x in win][-EVIDENCE_CAP:],
                    n,
                    rules.request_threshold,
                    rules.flood_weight,
                    confidence("request_flood", n, rules.request_threshold),
                    dict(
                        explanation=f"IP {ip}: {rules.request_window_seconds} sn içinde {n} HTTP isteği (eşik {rules.request_threshold}).",
                        window_seconds=rules.request_window_seconds,
                    ),
                )
            )
        denied = [x for x in seq if status_of(x.attributes) in (401, 403)]
        n, win = window_max(denied, span, fresh_ids)
        if n >= rules.unauthorized_threshold:
            paths = Counter(target(x.attributes) or "?" for x in win)
            out.append(
                raise_alert(
                    c,
                    rules,
                    version,
                    "unauthorized_access",
                    "src_ip",
                    ip,
                    [x.raw_id for x in win][-EVIDENCE_CAP:],
                    n,
                    rules.unauthorized_threshold,
                    rules.unauthorized_weight,
                    confidence("unauthorized_access", n, rules.unauthorized_threshold),
                    dict(
                        explanation=f"IP {ip}: {rules.window_seconds} sn içinde {n} adet 401/403 yanıtı (eşik {rules.unauthorized_threshold}).",
                        samples=[p[:300] for p, _ in paths.most_common(5)],
                    ),
                )
            )
        probes = [
            x
            for x in seq
            if (status_of(x.attributes) or 0) >= 400
            and SENSITIVE.search(target(x.attributes) or "")
        ]
        n, win = window_max(
            probes,
            span,
            fresh_ids,
            measure=lambda q: len({target(x.attributes) for x in q}),
        )
        if n >= rules.probe_threshold:
            paths = sorted({target(x.attributes) for x in win})
            out.append(
                raise_alert(
                    c,
                    rules,
                    version,
                    "sensitive_path_probe",
                    "src_ip",
                    ip,
                    [x.raw_id for x in win][-EVIDENCE_CAP:],
                    n,
                    rules.probe_threshold,
                    rules.probe_weight,
                    confidence("sensitive_path_probe", n, rules.probe_threshold),
                    dict(
                        explanation=f"IP {ip}: {rules.window_seconds} sn içinde {n} farklı hassas yol denendi (eşik {rules.probe_threshold}), tümü 4xx/5xx.",
                        samples=[p[:300] for p in paths[:10]],
                    ),
                )
            )
    return out


def auth_failures(c, lo, hi):
    return c.execute(
        sa.select(e.c.raw_id, e.c.occurred_at, e.c.src_ip, e.c.account)
        .where(
            e.c.action.in_(AUTH),
            e.c.outcome == "failure",
            e.c.account.is_not(None),
            e.c.occurred_at.between(lo, hi),
        )
        .order_by(e.c.occurred_at, e.c.raw_id)
    ).all()


def stuffing(c, rules, version, fresh, exempt):
    fails = [
        x for x in fresh if x.action in AUTH and x.outcome == "failure" and x.account
    ]
    if not fails:
        return []
    span = timedelta(seconds=rules.window_seconds)
    lo = min(aware(x.occurred_at) for x in fails) - span
    hi = max(aware(x.occurred_at) for x in fails) + span
    rows = [x for x in auth_failures(c, lo, hi) if not exempt(x.src_ip)]
    fresh_ids = {x.raw_id for x in fails}

    def measure(q):
        accounts = {x.account for x in q}
        ips = {x.src_ip for x in q if x.src_ip}
        if len(ips) < rules.stuffing_ips or len(q) > 3 * len(accounts):
            return 0
        return len(accounts)

    n, win = window_max(rows, span, fresh_ids, measure)
    if n < rules.stuffing_accounts:
        return []
    ips = Counter(str(x.src_ip) for x in win if x.src_ip)
    return [
        raise_alert(
            c,
            rules,
            version,
            "credential_stuffing",
            "campaign",
            "auth",
            [x.raw_id for x in win][-EVIDENCE_CAP:],
            n,
            rules.stuffing_accounts,
            rules.stuffing_weight,
            confidence("credential_stuffing", n, rules.stuffing_accounts),
            dict(
                explanation=(
                    f"{rules.window_seconds} sn içinde {len(ips)} farklı IP'den {n} farklı hesapta başarısız giriş; "
                    f"hesap başına ortalama {len(win) / n:.1f} deneme (eşik {rules.stuffing_accounts} hesap, {rules.stuffing_ips} IP)."
                ),
                sources=[ip for ip, _ in ips.most_common(10)],
            ),
            extra_groups=[["src_ip", ip] for ip, _ in ips.most_common(20)],
        )
    ]


def net_of(ip):
    try:
        addr = ip_address(str(ip))
    except ValueError:
        return str(ip)
    return str(ip_network(f"{addr}/{24 if addr.version == 4 else 64}", strict=False))


def _new_source_history(c, candidates, minimum):
    """Scan successful logins once, retaining one account's rolling window."""
    span = timedelta(days=30)
    times = [aware(x.occurred_at) for x in candidates]
    ids = {x.raw_id for x in candidates}
    query = (
        sa.select(e.c.account, e.c.occurred_at, e.c.raw_id, e.c.src_ip)
        .where(
            e.c.account.in_({x.account for x in candidates}),
            e.c.action.in_(AUTH),
            e.c.outcome == "success",
            e.c.src_ip.is_not(None),
            e.c.occurred_at.between(min(times) - span, max(times)),
        )
        .order_by(e.c.account, e.c.occurred_at, e.c.raw_id)
    )
    matches = {}
    network = lru_cache(maxsize=4096)(net_of)
    with c.execute(query.execution_options(yield_per=1000)) as rows:
        for _, logins in groupby(rows, key=lambda row: row.account):
            window = deque()
            sources, networks = Counter(), Counter()
            for _, timestamp, rid, ip in logins:
                since = timestamp - span
                while window and window[0][0] < since:
                    _, old = window.popleft()
                    sources[old] -= 1
                    if not sources[old]:
                        del sources[old]
                        subnet = network(old)
                        networks[subnet] -= 1
                        if not networks[subnet]:
                            del networks[subnet]
                addr = str(ip)
                # Evaluate before adding this login, including lower raw IDs
                # at the same timestamp and the exact 30-day boundary.
                if addr not in sources:
                    subnet = network(addr)
                    if rid in ids and len(window) >= minimum and subnet not in networks:
                        matches[rid] = (len(window), len(sources), sorted(sources)[:10])
                    networks[subnet] += 1
                sources[addr] += 1
                window.append((timestamp, addr))
    return matches


def new_source(c, rules, version, fresh):
    candidates = [
        x
        for x in fresh
        if x.action in AUTH and x.outcome == "success" and x.account and x.src_ip
    ]
    if not candidates:
        return []
    matches = _new_source_history(c, candidates, rules.new_source_history)
    out = []
    # Preserve alert order and suppression behavior across accounts.
    for x in candidates:
        if x.raw_id not in matches:
            continue
        total, distinct, known = matches[x.raw_id]
        out.append(
            raise_alert(
                c,
                rules,
                version,
                "new_source_login",
                "account",
                x.account,
                [x.raw_id],
                1,
                1,
                rules.new_source_weight,
                confidence("new_source_login"),
                dict(
                    explanation=(
                        f"{x.account} hesabı son 30 günde {total} başarılı girişi yalnızca "
                        f"{distinct} bilinen IP'den yaptı; {x.src_ip} ve ağı ({net_of(x.src_ip)}) ilk kez görüldü."
                    ),
                    known_sources=known,
                    new_source=str(x.src_ip),
                ),
            )
        )
    return out


def active_iocs(c):
    now = datetime.now(timezone.utc)
    return c.execute(
        sa.select(iocs).where(
            iocs.c.active,
            iocs.c.provenance == "verified",
            sa.or_(iocs.c.expires.is_(None), iocs.c.expires > now),
        )
    ).all()


def ioc_index(rows):
    exact, nets, other = {}, [], []
    for i in rows:
        if i.kind == "ip":
            try:
                exact[str(ip_address(i.value))] = i
            except ValueError:
                continue
        elif i.kind == "network":
            try:
                nets.append((ip_network(i.value, strict=False), i))
            except ValueError:
                continue
        else:
            other.append(i)
    return exact, nets, other


def match_ioc(index, ip=None, account=None, text=None):
    exact, nets, other = index
    if ip:
        ip = str(ip)
        if ip in exact:
            return exact[ip]
        try:
            addr = ip_address(ip)
        except ValueError:
            addr = None
        if addr:
            for net, i in nets:
                if addr.version == net.version and addr in net:
                    return i
    for i in other:
        v = i.value.lower()
        if i.kind == "account" and account and account.lower() == v:
            return i
        if (
            i.kind == "domain"
            and text
            and v in text
            and re.search(r"(?<![\w-])" + re.escape(v) + r"(?![\w-]|\.[\w-])", text)
        ):
            return i
        if i.kind in ("url", "user_agent") and text and v in text:
            return i
    return None


def ioc_matches(c, rules, version, fresh):
    rows = active_iocs(c)
    if not rows:
        return []
    from .intel import HASHES, extra_settings

    exempt = (
        set(c.scalar(sa.select(extra_settings.c.hash_exempt)) or [])
        if c.dialect.name == "postgresql" and any(i.kind in HASHES for i in rows)
        else set()
    )
    hashes = {
        (i.kind, i.value): i
        for i in sorted(rows, key=lambda i: (i.confidence, i.id))
        if i.kind in HASHES and i.value not in exempt
    }
    index = ioc_index([i for i in rows if i.kind not in HASHES])
    groups = {}
    for x in fresh:
        attrs = x.attributes if isinstance(x.attributes, dict) else {}
        text = " ".join(
            str(attrs.get(k, ""))
            for k in ("request", "url", "agent", "referer", "domain")
        ).lower()
        hit = match_ioc(index, x.src_ip, x.account, text)
        if not hit:
            for kind in ("sha256", "sha1", "md5"):
                value = attrs.get(kind)
                if isinstance(value, str) and (
                    hit := hashes.get((kind, value.lower()))
                ):
                    break
        if hit:
            g = groups.setdefault(
                hit.id,
                dict(
                    ioc=hit,
                    ids=[],
                    key=hit.value
                    if hit.kind in HASHES
                    else str(x.src_ip or x.account or hit.value),
                ),
            )
            g["ids"].append(x.raw_id)
    out = []
    now = datetime.now(timezone.utc)
    for iid, g in groups.items():
        i = g["ioc"]
        c.execute(
            iocs.update()
            .where(iocs.c.id == iid)
            .values(hits=iocs.c.hits + len(g["ids"]), last_seen=now)
        )
        bonus = 10 if rank(i.severity) >= 3 else 0
        out.append(
            raise_alert(
                c,
                rules,
                version,
                "ioc_match",
                "src_ip" if i.kind in ("ip", "network") else i.kind,
                g["key"],
                g["ids"],
                len(g["ids"]),
                1,
                rules.ioc_weight,
                int(i.confidence),
                dict(
                    explanation=(
                        f"{len(g['ids'])} olay doğrulanmış gösterge ile eşleşti: {i.kind} {i.value} "
                        f"(kaynak {i.source}, güven {i.confidence})."
                    ),
                    ioc=dict(
                        id=i.id,
                        kind=i.kind,
                        value=i.value,
                        source=i.source,
                        provenance=i.provenance,
                    ),
                    intel="verified",
                ),
                bonus=bonus,
                accumulate=True,
            )
        )
    return out


def anomaly_alerts(c, buckets):
    """Raise behavioural anomaly alerts from insights results.

    ``buckets`` is a list of (ip, [raw_ids], volume, score, reason).
    """
    from .detection import Rules, allowed, current

    version, config = current(c)
    rules = Rules(**config)
    exempt = allowed(rules)
    out = []
    for ip, ids, volume, score, reason in buckets:
        if (
            not ip
            or exempt(ip)
            or volume < rules.anomaly_min_volume
            or not score
            or score <= 0
        ):
            continue
        out.append(
            raise_alert(
                c,
                rules,
                version,
                "behavioral_anomaly",
                "src_ip",
                ip,
                ids[-EVIDENCE_CAP:],
                volume,
                rules.anomaly_min_volume,
                rules.anomaly_weight,
                confidence("behavioral_anomaly", volume, rules.anomaly_min_volume),
                dict(
                    explanation=f"Isolation Forest/hacim sapması {score:.3f} · {reason}",
                    model="isolation_forest",
                    intel="heuristic",
                ),
            )
        )
    return out

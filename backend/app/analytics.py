"""Deterministic behavioural analytics (V9).

Two kinds of findings are produced and labelled in ``details.basis``:

* ``signature`` – the event itself is security-relevant (privilege change,
  audit log cleared, new service). These are facts, not predictions.
* ``statistical`` – behaviour deviates from the entity's own baseline
  (login hour never seen before, hourly volume far above the median). These
  are anomalies to review, not confirmed threats, and carry lower weights.

No machine learning model is involved; baselines are simple counts over the
organization's own history and can be tuned in settings.baselines.
"""

import re
from collections import Counter, deque
from itertools import groupby
from datetime import timedelta
from statistics import median

import sqlalchemy as sa

from .catalog import TERMINAL
from .schema_v3 import e
from .schema_v4 import links
from .schema_v8 import alerts, cases
from .schema_v9 import assets, settings
from .util import aware

PRIV_WINDOWS = {
    "4728": "güvenlik grubuna üye eklendi",
    "4732": "yerel gruba üye eklendi",
    "4756": "evrensel gruba üye eklendi",
    "4720": "kullanıcı hesabı oluşturuldu",
}
TAMPER_WINDOWS = {
    "1102": "güvenlik günlüğü temizlendi",
    "4719": "denetim ilkesi değiştirildi",
}
SERVICE_WINDOWS = {"7045": "servis kuruldu", "4697": "servis kuruldu"}
PRIV_LINUX = re.compile(
    r"(usermod\s+.*-a?G\s*(sudo|wheel|adm|root)|useradd\s|visudo|/etc/sudoers|passwd\s+root|chmod\s+[0-7]*4[0-7]{3}\s)",
    re.I,
)
TAMPER_LINUX = re.compile(
    r"(auditctl\s+-D|systemctl\s+(stop|disable)\s+(auditd|rsyslog|syslog)|history\s+-c|setenforce\s+0|truncate\s+.*(/var/log|auth\.log)|rm\s+.*(/var/log|auth\.log))",
    re.I,
)
SERVICE_LINUX = re.compile(
    r"(systemctl\s+enable\s+|/etc/systemd/system/\S+\.service|crontab\s+-e)", re.I
)


def baselines(c):
    row = c.scalar(sa.select(settings.c.baselines)) or {}
    return dict(
        login_hours_min_history=int(row.get("login_hours_min_history", 20)),
        volume_factor=float(row.get("volume_factor", 3.0)),
        volume_min=int(row.get("volume_min", 20)),
        multi_threat_rules=int(row.get("multi_threat_rules", 3)),
    )


def message(x):
    attrs = x.attributes or {}
    return str(
        attrs.get("message") or attrs.get("command") or attrs.get("CommandLine") or ""
    )


def signatures(x):
    """(rule, reason) for a security-relevant event, else None."""
    if x.kind == "windows":
        for table, rule in (
            (TAMPER_WINDOWS, "admin_tampering"),
            (PRIV_WINDOWS, "privilege_change"),
            (SERVICE_WINDOWS, "service_install"),
        ):
            if x.action in table:
                return rule, f"Windows {x.action}: {table[x.action]}"
        return None
    text = message(x)
    if not text:
        return None
    for rx, rule in (
        (TAMPER_LINUX, "admin_tampering"),
        (PRIV_LINUX, "privilege_change"),
        (SERVICE_LINUX, "service_install"),
    ):
        if m := rx.search(text):
            return rule, f"{x.action}: “{m.group(0)[:80]}”"
    return None


def _login_history(c, candidates, minimum):
    """Summarize each account once, excluding ties and retaining the legacy cap."""
    if not candidates:
        return {}
    by_account = {}
    for x in candidates:
        by_account.setdefault(x.account, set()).add(aware(x.occurred_at))
    times = [t for group in by_account.values() for t in group]
    span = timedelta(days=60)
    query = (
        sa.select(e.c.account, e.c.occurred_at)
        .where(
            e.c.account.in_(list(by_account)),
            e.c.outcome == "success",
            e.c.occurred_at >= min(times) - span,
            e.c.occurred_at < max(times),
        )
        .order_by(e.c.account, e.c.occurred_at)
    )
    matches = {}
    with c.execute(query.execution_options(yield_per=2000)) as result:
        for account, group in groupby(result, key=lambda r: r[0]):
            history = (aware(r[1]) for r in group)
            entry = next(history, None)
            window = deque(maxlen=2001)
            hours = Counter()
            for t in sorted(by_account[account]):
                while entry is not None and entry < t:
                    if len(window) == window.maxlen:
                        hours[window[0].hour] -= 1
                    window.append(entry)
                    hours[entry.hour] += 1
                    entry = next(history, None)
                while window and window[0] < t - span:
                    hours[window.popleft().hour] -= 1
                if len(window) < minimum:
                    continue
                n, seen = len(window), {h for h in hours if hours[h]}
                if n > 2000:
                    # V11's LIMIT has no ordering. Preserve that exact sample
                    # for dense accounts rather than substituting the latest rows.
                    sampled = c.scalars(
                        sa.select(e.c.occurred_at)
                        .where(
                            e.c.account == account,
                            e.c.outcome == "success",
                            e.c.occurred_at < t,
                            e.c.occurred_at >= t - span,
                        )
                        .limit(2000)
                    ).all()
                    n, seen = len(sampled), {aware(h).hour for h in sampled}
                if n >= minimum and not seen.intersection(
                    {t.hour, (t.hour - 1) % 24, (t.hour + 1) % 24}
                ):
                    matches[account, t] = (n, sorted(seen))
    return matches


def run(c, rules, version, fresh):
    from .catalog import confidence
    from .engine import raise_alert

    out = []
    base = baselines(c)
    weights = dict(privilege_change=60, admin_tampering=80, service_install=45)
    # 1. Signature findings: every matching event is relevant on its own.
    for x in fresh:
        hit = signatures(x)
        if not hit:
            continue
        rule, reason = hit
        key = x.host or x.account or (str(x.src_ip) if x.src_ip else "?")
        out.append(
            raise_alert(
                c,
                rules,
                version,
                rule,
                "host" if x.host else "account",
                key,
                [x.raw_id],
                1,
                1,
                weights[rule],
                confidence(rule),
                dict(
                    explanation=f"{key}: {reason}.",
                    basis="signature",
                    account=x.account,
                ),
                accumulate=True,
            )
        )
    # 2. Login at an hour never seen for this account (statistical).
    candidates = [
        x
        for x in fresh
        if x.outcome == "success"
        and x.account
        and x.action in ("login", "sshd", "4624")
    ]
    unusual = _login_history(c, candidates, base["login_hours_min_history"])
    for x in candidates:
        t = aware(x.occurred_at)
        if (x.account, t) not in unusual:
            continue
        n, hours = unusual[x.account, t]
        out.append(
            raise_alert(
                c,
                rules,
                version,
                "unusual_login_time",
                "account",
                x.account,
                [x.raw_id],
                1,
                1,
                30,
                confidence("unusual_login_time"),
                dict(
                    explanation=f"{x.account} {t:%H}:00 UTC saatinde giriş yaptı; son {n} başarılı girişte bu saat (±1) hiç görülmedi.",
                    basis="statistical",
                    seen_hours=hours,
                ),
            )
        )
    # 3. Hourly account volume far above the account's own median (statistical).
    latest = {}
    for x in fresh:
        if x.account:
            t = aware(x.occurred_at)
            latest[x.account] = max(latest.get(x.account, t), t)
    # A current-hour count below the threshold cannot generate a finding.
    # Group by endpoint hour to avoid per-account history reads.
    groups = {}
    for account, t in latest.items():
        groups.setdefault(t.replace(minute=0, second=0, microsecond=0), []).append(
            account
        )
    eligible = set()
    for hour, accounts in groups.items():
        eligible.update(
            c.scalars(
                sa.select(e.c.account)
                .where(
                    e.c.account.in_(accounts),
                    e.c.occurred_at >= hour,
                    e.c.occurred_at < hour + timedelta(hours=1),
                )
                .group_by(e.c.account)
                .having(sa.func.count() >= base["volume_min"])
            )
        )
    for account in set(latest):
        if account not in eligible:
            continue
        hour = latest[account].replace(minute=0, second=0, microsecond=0)
        rows = c.execute(
            sa.select(e.c.occurred_at, e.c.raw_id)
            .where(
                e.c.account == account,
                e.c.occurred_at >= hour - timedelta(days=7),
                e.c.occurred_at < hour + timedelta(hours=1),
            )
            .limit(100000)
        ).all()
        buckets, now_ids = {}, []
        for t, rid in rows:
            h = aware(t).replace(minute=0, second=0, microsecond=0)
            if h == hour:
                now_ids.append(rid)
            else:
                buckets[h] = buckets.get(h, 0) + 1
        if len(buckets) < 24 or len(now_ids) < base["volume_min"]:
            continue
        med = median(list(buckets.values()) + [0] * max(0, 24 * 7 - len(buckets)))
        limit = max(base["volume_min"], base["volume_factor"] * max(med, 1))
        if len(now_ids) < limit:
            continue
        out.append(
            raise_alert(
                c,
                rules,
                version,
                "account_volume",
                "account",
                account,
                now_ids[-500:],
                len(now_ids),
                int(limit),
                30,
                confidence("account_volume", len(now_ids), int(limit)),
                dict(
                    explanation=f"{account}: bu saatte {len(now_ids)} olay; son 7 günün saatlik medyanı {med:g}, eşik {limit:g} (×{base['volume_factor']:g}).",
                    basis="statistical",
                ),
            )
        )
    # 4. Several distinct threats on one registered asset.
    out += multi_threat(c, rules, version, base)
    return [x for x in out if x]


def multi_threat(c, rules, version, base):
    from .catalog import confidence
    from .engine import raise_alert

    out = []
    for a in c.execute(sa.select(assets.c.kind, assets.c.value)).all():
        rows = c.execute(
            sa.select(alerts.c.rule, alerts.c.id)
            .join(cases, cases.c.id == alerts.c.id)
            .where(
                sa.func.lower(alerts.c.group_key) == a.value.lower(),
                cases.c.status.not_in(TERMINAL),
                alerts.c.rule != "asset_multi_threat",
            )
        ).all()
        distinct = sorted({r.rule for r in rows})
        if len(distinct) < base["multi_threat_rules"]:
            continue
        anchors = c.scalar(
            sa.select(sa.func.min(links.c.raw_id)).where(
                links.c.alert_id.in_([r.id for r in rows])
            )
        )
        if not anchors:
            continue
        out.append(
            raise_alert(
                c,
                rules,
                version,
                "asset_multi_threat",
                a.kind if a.kind != "ip" else "src_ip",
                a.value,
                [anchors],
                len(distinct),
                base["multi_threat_rules"],
                55,
                confidence(
                    "asset_multi_threat", len(distinct), base["multi_threat_rules"]
                ),
                dict(
                    explanation=f"{a.value} varlığında {len(distinct)} farklı kural açık: {', '.join(distinct)}.",
                    basis="correlation",
                    rules=distinct,
                ),
            )
        )
    return out

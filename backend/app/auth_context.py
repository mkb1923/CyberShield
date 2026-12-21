"""Explainable contextual scoring for authentication and privilege alerts.

A detection rule decides *that* something matched. This module decides how
much an analyst should care, from evidence the organization already holds:

* familiar sources: the account succeeded from the same address (or, for
  public addresses, the same /24 or /64) in the 30 days before the alert's
  first event;
* regular cadence: failures arrive at a near-constant interval, typical of a
  scheduled job retrying an expired credential;
* follow-up success from an unfamiliar source;
* administrator history: the actor ran privileged commands on the same host
  before, and the session came from a familiar source;
* usual hours: a first-seen source at an hour the account normally works;
* asset criticality: the host is registered with risk >= 70 or a ``critical``
  tag.

Every factor is a signed number of points with a reason. The sum is added to
the rule's score (``details.context``), never to its decision: an alert is
always stored and linked to its evidence, a benign context only lowers its
severity out of the actionable queue. Disable with ``context_scoring: 0`` in
the rule settings. All queries run in the caller's transaction, so row level
security limits them to the alert's organization.
"""

import re
import weakref
from functools import lru_cache
from datetime import timedelta
from ipaddress import ip_address, ip_network
from statistics import mean, pstdev

import sqlalchemy as sa

from .schema_v3 import e
from .util import aware

AUTH = ("login", "4624", "4625", "vpn_login")
HISTORY = timedelta(days=30)
RULES = {
    "brute_force",
    "password_spraying",
    "credential_stuffing",
    "success_after_failures",
    "auth_pressure",
    "new_source_login",
    "privilege_change",
    "corr_multi_stage_auth",
    "corr_multi_account_source",
    "corr_baseline_shift",
}
# Moves the highest short-window base score (65) below the medium band (25).
FAMILIAR = -45
CADENCE = -5
UNFAMILIAR_SUCCESS = 10
UNKNOWN_SOURCE = 5
ADMIN_ROUTINE = -40
UNFAMILIAR_SESSION = 15
USUAL_HOURS = -15
CRITICAL_ASSET = 10


# Organization-internal space (RFC 1918, RFC 6598 shared CGNAT, RFC 4193,
# loopback and link-local). Documentation and benchmark ranges are public here.
INTERNAL = [
    ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
]


@lru_cache(maxsize=8192)
def network(ip):
    """Familiarity unit: the public /24 (/64), or the exact private address.

    A public /24 usually belongs to one provider pool (DHCP renewals). Inside
    an organization a /24 is an office or server LAN shared by many people, so
    only the exact private address counts as familiar there.
    """
    try:
        addr = ip_address(str(ip))
    except ValueError:
        return str(ip)
    if any(addr in net for net in INTERNAL if net.version == addr.version):
        return str(addr)
    return str(ip_network(f"{addr}/{24 if addr.version == 4 else 64}", strict=False))


def _events(c, ids):
    return c.execute(
        sa.select(
            e.c.raw_id,
            e.c.occurred_at,
            e.c.account,
            e.c.src_ip,
            e.c.host,
            e.c.action,
            e.c.outcome,
            e.c.attributes,
        )
        .where(e.c.raw_id.in_(ids))
        .order_by(e.c.occurred_at, e.c.raw_id)
    ).all()


def familiar_pairs(c, accounts, before):
    """{account: (addresses, networks)} of successful logins in the 30 days before."""
    if not accounts:
        return {}
    rows = c.execute(
        sa.select(e.c.account, e.c.src_ip)
        .where(
            e.c.account.in_(sorted(accounts)),
            e.c.outcome == "success",
            e.c.action.in_(AUTH),
            e.c.src_ip.is_not(None),
            e.c.occurred_at >= before - HISTORY,
            e.c.occurred_at < before,
        )
        .distinct()
    ).all()
    out = {}
    for account, ip in rows:
        addrs, nets = out.setdefault(account, (set(), set()))
        addrs.add(str(ip))
        nets.add(network(ip))
    return out


def is_familiar(known, account, ip):
    addrs, nets = known.get(account, ((), ()))
    return str(ip) in addrs or network(ip) in nets


def _critical_assets(c):
    """Critical asset names and values of the organization, once per transaction."""
    from .schema_v9 import assets
    from .tenancy import current

    tx, org = c.get_transaction(), current()
    cache = c.info.get("cs_critical")
    if cache is None or cache[0]() is not tx or cache[1] != org:
        rows = c.execute(
            sa.select(
                assets.c.value, assets.c.name, assets.c.risk, assets.c.tags
            ).where(sa.or_(assets.c.risk >= 70, assets.c.tags.is_not(None)))
        ).all()
        names = set()
        for value, name, risk, tags in rows:
            tags = tags if isinstance(tags, list) else []
            if (risk or 0) >= 70 or "critical" in [str(t).lower() for t in tags]:
                names.update(str(x) for x in (value, name) if x)
        cache = (weakref.ref(tx), org, names)
        c.info["cs_critical"] = cache
    return cache[2]


def _critical(c, hosts):
    critical = _critical_assets(c) if hosts else set()
    return sorted(h for h in hosts if h in critical)


def _cadence(times):
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    gaps = [g for g in gaps if g > 0]
    if len(gaps) < 5:
        return None
    m = mean(gaps)
    return round(pstdev(gaps) / m, 3) if m else None


SUDO = re.compile(r"^\s*([\w.@-]+) : ")


def _actor(x):
    attrs = x.attributes or {}
    data = attrs.get("EventData") or {}
    if data.get("SubjectUserName"):
        return str(data["SubjectUserName"])
    if x.account:
        return str(x.account)
    m = SUDO.match(str(attrs.get("message") or ""))
    return m.group(1) if m else ""


def _privilege(c, rows, factors):
    from .analytics import signatures
    from .schema_v3 import b, r

    total = 0
    for x in rows:
        kind = c.scalar(
            sa.select(b.c.kind)
            .select_from(r.join(b, b.c.id == r.c.batch))
            .where(r.c.id == x.raw_id)
        )
        actor = _actor(x)
        at = aware(x.occurred_at)
        prior = c.execute(
            sa.select(e.c.action, e.c.attributes, e.c.account)
            .where(
                e.c.host == x.host,
                e.c.occurred_at >= at - HISTORY,
                e.c.occurred_at < at - timedelta(hours=1),
                e.c.raw_id != x.raw_id,
                sa.or_(
                    e.c.account == actor,
                    e.c.action.in_(("4728", "4732", "4756", "sudo")),
                ),
            )
            .limit(500)
        ).all()
        routine = sum(
            1
            for p in prior
            if signatures(
                type(
                    "X", (), dict(kind=kind, action=p.action, attributes=p.attributes)
                )()
            )
            and (_actor(p) == actor)
        )
        ip = x.src_ip
        if not ip:
            ip = c.scalar(
                sa.select(e.c.src_ip)
                .where(
                    e.c.account == actor,
                    e.c.host == x.host,
                    e.c.outcome == "success",
                    e.c.action.in_(AUTH),
                    e.c.occurred_at <= at,
                    e.c.occurred_at >= at - timedelta(hours=12),
                )
                .order_by(e.c.occurred_at.desc())
                .limit(1)
            )
        known = familiar_pairs(c, {actor}, at - timedelta(minutes=1)) if ip else {}
        familiar = bool(ip) and is_familiar(known, actor, ip)
        if routine and familiar:
            total += ADMIN_ROUTINE
            factors.append(
                dict(
                    factor="routine_administration",
                    points=ADMIN_ROUTINE,
                    reason=f"{actor} ran {routine} earlier privileged command(s) on "
                    f"{x.host} in 30 days and the session came from a familiar "
                    f"address ({ip}).",
                )
            )
        elif ip and not familiar:
            total += UNFAMILIAR_SESSION
            factors.append(
                dict(
                    factor="unfamiliar_session",
                    points=UNFAMILIAR_SESSION,
                    reason=f"The session of {actor} came from {ip}, not seen for this "
                    "account in 30 days.",
                )
            )
        break  # One privileged event per call; extensions re-evaluate.
    return total


def assess(c, rule, ids):
    """Return (points, factors) for an alert's new evidence."""
    if rule not in RULES or not ids:
        return 0, []
    rows = _events(c, ids)
    factors = []
    total = 0
    if rule == "privilege_change":
        total += _privilege(c, rows, factors)
    else:
        auth = [x for x in rows if x.action in AUTH and x.account and x.src_ip]
        if not auth:
            return 0, []
        first = aware(auth[0].occurred_at)
        known = familiar_pairs(c, {x.account for x in auth}, first)
        fails = [x for x in auth if x.outcome == "failure"]
        wins = [x for x in auth if x.outcome == "success"]
        sample = fails or wins
        familiar = [x for x in sample if is_familiar(known, x.account, x.src_ip)]
        share = len(familiar) / len(sample)
        if share >= 0.8:
            total += FAMILIAR
            factors.append(
                dict(
                    factor="familiar_sources",
                    points=FAMILIAR,
                    reason=f"{len(familiar)} of {len(sample)} attempts came from "
                    "addresses where the same account logged in successfully in the "
                    "previous 30 days.",
                )
            )
            cv = _cadence([aware(x.occurred_at) for x in fails])
            if cv is not None and cv < 0.1 and len({x.account for x in fails}) == 1:
                total += CADENCE
                factors.append(
                    dict(
                        factor="regular_cadence",
                        points=CADENCE,
                        reason=f"Failures repeat at a near-constant interval (variation "
                        f"{cv}), typical of a scheduled job with an outdated credential.",
                    )
                )
        elif share == 0:
            seen = c.scalar(
                sa.select(sa.func.count())
                .select_from(e)
                .where(
                    e.c.src_ip.in_(sorted({str(x.src_ip) for x in sample})),
                    e.c.outcome == "success",
                    e.c.occurred_at < first,
                    e.c.occurred_at >= first - HISTORY,
                )
            )
            if not seen:
                total += UNKNOWN_SOURCE
                factors.append(
                    dict(
                        factor="unknown_source",
                        points=UNKNOWN_SOURCE,
                        reason="No successful login from these addresses in the "
                        "organization in the previous 30 days.",
                    )
                )
        late = [x for x in wins if not is_familiar(known, x.account, x.src_ip)]
        if fails and late:
            total += UNFAMILIAR_SUCCESS
            factors.append(
                dict(
                    factor="unfamiliar_success",
                    points=UNFAMILIAR_SUCCESS,
                    reason=f"Successful login for {late[0].account} from unfamiliar "
                    f"{late[0].src_ip} within the evidence window.",
                )
            )
        if rule == "new_source_login" and wins:
            x = wins[-1]
            at = aware(x.occurred_at)
            prior_fail = c.scalar(
                sa.select(sa.func.count())
                .select_from(e)
                .where(
                    e.c.account == x.account,
                    e.c.src_ip == x.src_ip,
                    e.c.outcome == "failure",
                    e.c.occurred_at.between(at - timedelta(hours=1), at),
                )
            )
            hours = {
                aware(t).hour
                for t in c.scalars(
                    sa.select(e.c.occurred_at)
                    .where(
                        e.c.account == x.account,
                        e.c.outcome == "success",
                        e.c.occurred_at >= at - HISTORY,
                        e.c.occurred_at < at,
                    )
                    .limit(2000)
                )
            }
            if not prior_fail and hours & {
                at.hour,
                (at.hour - 1) % 24,
                (at.hour + 1) % 24,
            }:
                total += USUAL_HOURS
                factors.append(
                    dict(
                        factor="usual_hours",
                        points=USUAL_HOURS,
                        reason=f"No failed attempt preceded it and {at:%H}:00 UTC is "
                        "within the account's usual login hours.",
                    )
                )
    critical = _critical(c, {x.host for x in rows if x.host})
    if critical:
        total += CRITICAL_ASSET
        factors.append(
            dict(
                factor="critical_asset",
                points=CRITICAL_ASSET,
                reason="Critical asset: " + ", ".join(critical[:5]),
            )
        )
    return total, factors

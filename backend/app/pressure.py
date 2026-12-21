"""Long-window authentication evidence over normalized, tenant-visible events."""

from collections import Counter, defaultdict, deque
from datetime import timedelta
import sqlalchemy as sa
from .schema_v3 import e
from .util import aware

AUTH = ("login", "4624", "4625", "vpn_login")


class PressureCapacity(RuntimeError):
    """Stop before the database bind limit. The worker records the class."""


def peaks(rows, fresh, cfg, dim):
    """One pass over ordered events. Collapse identical observations, retain witnesses."""
    window = deque()
    counts = Counter()
    seen = set()
    span = timedelta(minutes=cfg.pressure_minutes)
    best = None
    newest = None
    for x in rows:
        at = aware(x.occurred_at)
        while window and at - window[0][0] > span:
            _, _, peer, sig = window.popleft()
            seen.remove(sig)
            counts[peer] -= 1
            if not counts[peer]:
                del counts[peer]
        ip = str(x.src_ip or "")
        peer = ip if dim == "account" else x.account
        if not peer:
            continue
        success = x.outcome == "success"
        if not success:
            sig = (at, ip, x.account, x.host)
            if sig in seen:
                continue
            seen.add(sig)
            window.append((at, x.raw_id, peer, sig))
            counts[peer] += 1
            if x.raw_id in fresh:
                newest = at
        n = len(window)
        if not n or (x.raw_id not in fresh and (not newest or at - newest > span)):
            continue
        duration = (at - window[0][0]).total_seconds()
        # Independent corroboration for short runs. Never classify a success
        # on a shared address as a success by another account.
        if dim == "account" and success and n >= cfg.pressure_followup and ip in counts:
            reason, threshold = "success_after_failures", cfg.pressure_followup
        elif (
            not success
            and len(counts) >= cfg.pressure_peers
            and n >= cfg.pressure_followup
        ):
            reason, threshold = (
                "multiple_sources" if dim == "account" else "multiple_accounts",
                cfg.pressure_followup,
            )
        elif (
            not success
            and dim == "account"
            and n >= cfg.pressure_failures
            and duration >= 300
        ):
            reason, threshold = "sustained_failures", cfg.pressure_failures
        else:
            continue
        rank = (success, len(counts), n)
        if best is None or rank > best[0]:
            # Store boundaries, materialize evidence only for the winning window.
            best = (rank, window[0][1], x.raw_id, reason, threshold, window[0][0], at)
    return best


def run(c, rules, version, events, cfg):
    from .detection import allowed
    from .engine import raise_alert

    exempt = allowed(rules)
    span = timedelta(minutes=cfg.pressure_minutes)
    out = []
    for dim in ("account", "src_ip"):
        groups = defaultdict(list)
        for x in events:
            if (
                x.action in AUTH
                and x.outcome in ("failure", "success")
                and x.occurred_at
                and x.account
                and x.src_ip
            ):
                groups[getattr(x, dim)].append(x)
        for key, batch in groups.items():
            times = [aware(x.occurred_at) for x in batch]
            query = (
                sa.select(
                    e.c.raw_id,
                    e.c.occurred_at,
                    e.c.account,
                    e.c.host,
                    e.c.src_ip,
                    e.c.outcome,
                )
                .where(
                    e.c[dim] == key,
                    e.c.account.is_not(None),
                    e.c.src_ip.is_not(None),
                    e.c.action.in_(AUTH),
                    e.c.outcome.in_(("failure", "success")),
                    e.c.occurred_at.between(min(times) - span, max(times) + span),
                )
                .order_by(e.c.occurred_at, e.c.raw_id)
                .limit(100001)
            )
            rows = c.execute(query).all()
            if len(rows) > 100000:
                raise PressureCapacity(
                    "pressure entity window exceeds 100000 observations"
                )
            rows = [x for x in rows if not exempt(x.src_ip)]
            peak = peaks(rows, {x.raw_id for x in batch}, cfg, dim)
            if not peak:
                continue
            (success, peers, n), first, last, reason, threshold, start, end = peak
            ids = []
            collecting = False
            seen = set()
            for x in rows:
                if x.raw_id == first:
                    collecting = True
                sig = (x.occurred_at, x.src_ip, x.account, x.host)
                if collecting and x.outcome == "failure" and sig not in seen:
                    seen.add(sig)
                    ids.append(x.raw_id)
                if x.raw_id == last:
                    if success:
                        ids.append(last)
                    break
            if len(ids) > 30000:
                raise PressureCapacity()
            details = dict(
                reason=reason,
                distinct_peers=peers,
                followed_by_success=success,
                failures=n,
                start=start.isoformat(),
                end=end.isoformat(),
                window_minutes=cfg.pressure_minutes,
                explanation=f"{key} · {reason} · {n} başarısız giriş, {peers} farklı karşı taraf. {start.isoformat()} – {end.isoformat()}",
            )
            out.append(
                raise_alert(
                    c,
                    rules,
                    version,
                    "auth_pressure",
                    dim,
                    key,
                    ids,
                    n,
                    threshold,
                    55,
                    75 if success else 60,
                    details,
                )
            )
    out.extend(long_window(c, rules, version, events, cfg))
    return out


LONG = dict(
    account=("low_and_slow", "pressure_long_failures"),
    src_ip=("slow_spray", "pressure_long_accounts"),
    host=("multi_account_host", "pressure_long_accounts"),
)


def long_window(c, rules, version, events, cfg):
    """Slow attempts below short-window thresholds, from unfamiliar sources only.

    A failure counts when the account never logged in successfully from that
    address or its /24 (/64) in the 30 days before. ``account`` needs
    ``pressure_long_failures`` such failures spread over at least an hour;
    ``src_ip`` and ``host`` need ``pressure_long_accounts`` distinct accounts
    over at least 30 minutes (``host`` also needs three addresses).
    """
    from .auth_context import familiar_pairs, is_familiar
    from .detection import allowed
    from .engine import raise_alert

    exempt = allowed(rules)
    span = timedelta(hours=cfg.pressure_long_hours)
    fresh = [
        x
        for x in events
        if x.action in AUTH
        and x.outcome == "failure"
        and x.occurred_at
        and x.account
        and x.src_ip
        and not exempt(x.src_ip)
    ]
    out = []
    for dim, (reason, setting) in LONG.items():
        groups = defaultdict(list)
        for x in fresh:
            if getattr(x, dim):
                groups[getattr(x, dim)].append(aware(x.occurred_at))
        for key, times in groups.items():
            rows = c.execute(
                sa.select(
                    e.c.raw_id, e.c.occurred_at, e.c.account, e.c.src_ip, e.c.host
                )
                .where(
                    e.c[dim] == key,
                    e.c.account.is_not(None),
                    e.c.src_ip.is_not(None),
                    e.c.action.in_(AUTH),
                    e.c.outcome == "failure",
                    e.c.occurred_at.between(min(times) - span, max(times) + span),
                )
                .order_by(e.c.occurred_at, e.c.raw_id)
                .limit(30001)
            ).all()
            if len(rows) > 30000:
                raise PressureCapacity("long window exceeds 30000 failures")
            rows = [x for x in rows if not exempt(x.src_ip)]
            if not rows:
                continue
            known = familiar_pairs(
                c, {x.account for x in rows}, aware(rows[0].occurred_at)
            )
            seen, picked = set(), []
            for x in rows:
                sig = (x.occurred_at, str(x.src_ip), x.account, x.host)
                if sig in seen or is_familiar(known, x.account, x.src_ip):
                    continue
                seen.add(sig)
                picked.append(x)
            need = getattr(cfg, setting)
            best = None
            window = deque()
            for x in picked:
                at = aware(x.occurred_at)
                window.append(x)
                while at - aware(window[0].occurred_at) > span:
                    window.popleft()
                accounts = {y.account for y in window}
                sources = {str(y.src_ip) for y in window}
                duration = (at - aware(window[0].occurred_at)).total_seconds()
                if dim == "account":
                    ok = len(window) >= need and duration >= 3600
                    size = len(window)
                else:
                    ok = len(accounts) >= need and duration >= 1800
                    ok = ok and (dim != "host" or len(sources) >= 3)
                    size = len(accounts)
                if ok and (best is None or size > best[0]):
                    best = (size, list(window), len(sources), len(accounts), duration)
            if not best:
                continue
            size, window, sources, accounts, duration = best
            start, end = aware(window[0].occurred_at), aware(window[-1].occurred_at)
            details = dict(
                reason=reason,
                distinct_peers=sources if dim != "src_ip" else accounts,
                distinct_accounts=accounts,
                distinct_sources=sources,
                failures=len(window),
                followed_by_success=False,
                start=start.isoformat(),
                end=end.isoformat(),
                window_minutes=cfg.pressure_long_hours * 60,
                explanation=(
                    f"{key} · {reason} · {len(window)} failed logins from addresses "
                    f"unfamiliar to the account, {accounts} account(s), {sources} "
                    f"source(s), over {round(duration / 3600, 1)} h "
                    f"({start.isoformat()} – {end.isoformat()})."
                ),
            )
            out.append(
                raise_alert(
                    c,
                    rules,
                    version,
                    "auth_pressure",
                    dim,
                    key,
                    [x.raw_id for x in window],
                    size,
                    need,
                    55,
                    60,
                    details,
                )
            )
    return out

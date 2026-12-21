"""Long-window authentication evidence over normalized, tenant-visible events."""

from collections import Counter, defaultdict, deque
from datetime import timedelta
import sqlalchemy as sa
from .schema_v3 import e
from .util import aware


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
                x.action in ("login", "4624", "4625")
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
                    e.c.action.in_(("login", "4624", "4625")),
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
    return out

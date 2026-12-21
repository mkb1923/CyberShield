from collections import Counter, defaultdict, deque
from datetime import timedelta
import sqlalchemy as sa
from ipaddress import ip_address, ip_network
from pydantic import BaseModel, ConfigDict, Field, field_validator
from .schema_v3 import b, r, e
from .schema_v4 import versions, alerts, links


class Rules(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    window_seconds: int = Field(ge=1, le=86400)
    failures: int = Field(ge=2, le=10000)
    distinct_accounts: int = Field(ge=2, le=10000)
    brute_weight: int = Field(ge=0, le=80)
    spray_weight: int = Field(ge=0, le=80)
    success_weight: int = Field(ge=75, le=80)
    # Revision 008 settings. Defaults keep stored version 1 configs valid.
    web_weight: int = Field(55, ge=0, le=80)
    web_min_signal: int = Field(30, ge=10, le=100)
    request_window_seconds: int = Field(60, ge=1, le=3600)
    request_threshold: int = Field(300, ge=10, le=1000000)
    flood_weight: int = Field(40, ge=0, le=80)
    unauthorized_threshold: int = Field(20, ge=2, le=100000)
    unauthorized_weight: int = Field(45, ge=0, le=80)
    probe_threshold: int = Field(5, ge=2, le=1000)
    probe_weight: int = Field(45, ge=0, le=80)
    stuffing_accounts: int = Field(20, ge=3, le=100000)
    stuffing_ips: int = Field(3, ge=2, le=100000)
    stuffing_weight: int = Field(65, ge=0, le=80)
    new_source_history: int = Field(3, ge=1, le=1000)
    new_source_weight: int = Field(35, ge=0, le=80)
    ioc_weight: int = Field(70, ge=0, le=80)
    anomaly_weight: int = Field(30, ge=0, le=80)
    anomaly_min_volume: int = Field(20, ge=1, le=1000000)
    correlation_seconds: int = Field(3600, ge=0, le=604800)
    # V13: explainable contextual scoring (app/auth_context.py). 1 = on.
    context_scoring: int = Field(1, ge=0, le=1)
    allowlist: list[str] = Field(default_factory=list, max_length=200)
    disabled: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("allowlist")
    @classmethod
    def networks(cls, value):
        return [str(ip_network(v, strict=False)) for v in value]

    @field_validator("disabled")
    @classmethod
    def known(cls, value):
        from .catalog import RULES

        unknown = [v for v in value if v not in RULES or v == "manual_report"]
        if unknown:
            raise ValueError("Bilinmeyen kural: " + ", ".join(unknown))
        return sorted(set(value))


def allowed(rules):
    nets = [ip_network(n) for n in rules.allowlist]

    def check(ip):
        if not ip or not nets:
            return False
        try:
            addr = ip_address(str(ip))
        except ValueError:
            return False
        return any(addr.version == n.version and addr in n for n in nets)

    return check


def current(c):
    return c.execute(
        sa.select(versions).order_by(versions.c.version.desc()).limit(1)
    ).one()


def risk(weight, observed, threshold):
    extra = min(10, observed - threshold)
    score = min(100, weight + extra)
    return dict(
        score=score,
        severity=["Düşük", "Orta", "Yüksek", "Kritik"][min(3, score // 25)],
        risk=dict(
            version=1, weight=weight, excess=extra, ip_reputation=None, anomaly=None
        ),
    )


def detect(c, batch):
    if c.dialect.name == "postgresql":
        c.execute(sa.text("SELECT pg_advisory_xact_lock(480034)"))
    version, config = current(c)
    rules = Rules(**config)
    span = timedelta(seconds=rules.window_seconds)
    query = (
        sa.select(
            e.c.raw_id,
            e.c.occurred_at,
            e.c.src_ip,
            e.c.account,
            e.c.outcome,
            b.c.kind,
            sa.case(
                (b.c.kind == "linux", e.c.attributes["attempts"].as_integer())
            ).label("attempts"),
            r.c.batch,
        )
        .select_from(e.join(r).join(b))
        .where(
            e.c.action.in_(["login", "4624", "4625", "vpn_login"]),
            e.c.outcome.in_(["failure", "success"]),
        )
    )
    exempt = allowed(rules)
    fresh = [
        x for x in c.execute(query.where(r.c.batch == batch)) if not exempt(x.src_ip)
    ]
    if not fresh:
        return
    times = [x.occurred_at for x in fresh]
    matches = {}
    for dimension in ("src_ip", "account"):
        keys = {getattr(x, dimension) for x in fresh if getattr(x, dimension)}
        if not keys:
            continue
        groups = defaultdict(list)
        # Limit each read to affected identities and event time range.
        col = e.c[dimension]
        rows = c.execute(
            query.where(
                col.in_(keys),
                e.c.occurred_at.between(min(times) - span, max(times) + span),
            ).order_by(e.c.occurred_at, e.c.raw_id)
        )
        for x in rows:
            if not exempt(x.src_ip):
                groups[getattr(x, dimension)].append(x)
        for key, rows in groups.items():
            window = deque()
            failures = []
            accounts = Counter()
            total = new = 0
            for x in rows:
                while window and window[0][0].occurred_at < x.occurred_at - span:
                    old, n = window.popleft()
                    total -= n
                    new -= old.batch == batch
                    if old.account:
                        accounts[old.account] -= 1
                        if not accounts[old.account]:
                            del accounts[old.account]
                success = x.outcome == "success"
                if not success:
                    n = x.attempts if x.kind == "linux" and x.attempts else 1
                    total += n
                    new += x.batch == batch
                    window.append((x, n))
                    failures.append(x.raw_id)
                    if x.account:
                        accounts[x.account] += 1
                if not new and x.batch != batch:
                    continue
                base = dict(
                    version=version,
                    dimension=dimension,
                    group_key=str(key),
                    anchor=x.raw_id,
                    occurred_at=x.occurred_at,
                )
                if total >= rules.failures:
                    collect(
                        matches,
                        base,
                        "success_after_failures" if success else "brute_force",
                        rules.failures,
                        rules.success_weight if success else rules.brute_weight,
                        failures,
                        len(window),
                    )
                if (
                    not success
                    and dimension == "src_ip"
                    and len(accounts) >= rules.distinct_accounts
                ):
                    collect(
                        matches,
                        base,
                        "password_spraying",
                        rules.distinct_accounts,
                        rules.spray_weight,
                        failures,
                        len(window),
                    )

    persist(c, matches, rules)


def collect(matches, base, rule, threshold, weight, failures, size):
    # Both dimensions may explain the same trigger.
    key = (rule, base["anchor"])
    if key not in matches:
        matches[key] = (base, [], [], threshold, weight)
    _, groups, ids, _, _ = matches[key]
    groups.append([base["dimension"], base["group_key"]])
    # Store only offsets into each group's shared event sequence.
    ids.append((failures, len(failures) - size, len(failures)))


def persist(c, matches, rules=None):
    from .schema_v5 import cases
    from .catalog import TERMINAL

    if not matches:
        return
    version = next(iter(matches.values()))[0]["version"]
    active = {}
    for row in c.execute(
        sa.select(cases.c.id, cases.c.groups, alerts.c.rule)
        .join(alerts)
        .where(alerts.c.version == version, cases.c.status.not_in(TERMINAL))
        .order_by(cases.c.id)
    ):
        for d, k in row.groups:
            active[row.rule, d, k] = row.id
    # Triggers already explained by a resolved or closed alert of this rule
    # version. Only this batch's anchors are looked up (formerly every link
    # of every closed alert was read on each batch, growing without bound).
    anchors = sorted({anchor for _, anchor in matches})
    closed = set()
    for i in range(0, len(anchors), 5000):
        closed.update(
            (rule, raw_id)
            for rule, raw_id in c.execute(
                sa.select(alerts.c.rule, links.c.raw_id)
                .select_from(
                    links.join(alerts, alerts.c.id == links.c.alert_id).join(
                        cases, cases.c.id == alerts.c.id
                    )
                )
                .where(
                    alerts.c.version == version,
                    cases.c.status.in_(TERMINAL),
                    links.c.raw_id.in_(anchors[i : i + 5000]),
                )
            )
        )
    pending = {}
    covered = {}
    created = []
    off = set(getattr(rules, "disabled", ()) or ())
    for key, (base, groups, ids, threshold, weight) in matches.items():
        rule, anchor = key
        if key in closed or rule in off:
            continue
        from .correlation import suppressed

        if any(suppressed(c, rule, d, k) for d, k in groups):
            continue
        aid = next(
            (active[rule, d, k] for d, k in groups if (rule, d, k) in active), None
        )
        if aid is None:
            aid = c.execute(
                alerts.insert().values(**base, rule=rule, threshold=threshold)
            ).inserted_primary_key[0]
            created.append(aid)
        if aid not in pending:
            pending[aid] = (rule, [], set(), threshold, weight)
        _, aliases, evidence, _, _ = pending[aid]
        for d, k in groups:
            if active.setdefault((rule, d, k), aid) == aid and [d, k] not in aliases:
                aliases.append([d, k])
        evidence.add(anchor)
        for sequence, start, end in ids:
            cursor = (aid, id(sequence))
            # A second dimension may visit triggers out of order, so merge
            # only the overlap with the last interval.
            lo, hi = covered.get(cursor, (start, start))
            if start < lo or start > hi:
                evidence.update(sequence[start:end])
                covered[cursor] = (start, end)
            elif end > hi:
                evidence.update(sequence[hi:end])
                covered[cursor] = (lo, end)
    touched = []
    for aid, (rule, groups, ids, threshold, weight) in pending.items():
        old = c.execute(sa.select(cases).where(cases.c.id == aid)).first()
        if old:
            groups += [g for g in old.groups if g not in groups]
            ids.difference_update(
                c.scalars(sa.select(links.c.raw_id).where(links.c.alert_id == aid))
            )
        if not ids:
            continue
        touched.append(aid)
        c.execute(links.insert(), [dict(alert_id=aid, raw_id=i) for i in ids])
        attempts = sa.case(
            (
                b.c.kind == "linux",
                sa.func.coalesce(e.c.attributes["attempts"].as_integer(), 1),
            ),
            else_=1,
        )
        metric = (
            sa.func.count(sa.distinct(e.c.account))
            if rule == "password_spraying"
            else sa.func.sum(sa.case((e.c.outcome == "failure", attempts), else_=0))
        )
        first, last, count = c.execute(
            sa.select(
                sa.func.min(e.c.occurred_at), sa.func.max(e.c.occurred_at), metric
            )
            .select_from(links.join(e).join(r).join(b))
            .where(links.c.alert_id == aid)
        ).one()
        anchor = c.scalar(
            sa.select(e.c.raw_id)
            .join(links)
            .where(links.c.alert_id == aid, e.c.occurred_at == last)
            .order_by(e.c.raw_id.desc())
        )
        count = int(count)
        values = risk(weight, count, threshold)
        if getattr(rules, "context_scoring", 0):
            from .auth_context import assess
            from .schema_v8 import alerts as full

            # Re-assess the whole evidence set so a later familiar batch can
            # never dilute an earlier unfamiliar one (bounded to 5000 events).
            evidence_ids = c.scalars(
                sa.select(links.c.raw_id)
                .where(links.c.alert_id == aid)
                .order_by(links.c.raw_id.desc())
                .limit(5000)
            ).all()
            points, factors = assess(c, rule, evidence_ids)
            if factors:
                score = max(0, min(100, values["score"] + points))
                values.update(
                    score=score,
                    severity=["Düşük", "Orta", "Yüksek", "Kritik"][min(3, score // 25)],
                    risk=dict(values["risk"], context=points),
                    details=dict(
                        c.scalar(sa.select(full.c.details).where(full.c.id == aid))
                        or {},
                        context=factors,
                        context_points=points,
                    ),
                )
        from .schema_v8 import alerts as full

        c.execute(
            full.update()
            .where(full.c.id == aid)
            .values(anchor=anchor, occurred_at=last, observed=count, **values)
        )
        stmt = (
            cases.update().where(cases.c.id == aid)
            if old
            else cases.insert().values(id=aid)
        )
        c.execute(
            stmt.values(
                first_seen=first, last_seen=last, groups=groups, updated=sa.func.now()
            )
        )
        if not old:
            from .schema_v5 import notify

            notify(c, aid, f"Yeni alarm · {rule}")
    from .engine import after_auth

    after_auth(c, created, touched, rules)

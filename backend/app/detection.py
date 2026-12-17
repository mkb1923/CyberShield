from collections import Counter, defaultdict, deque
from datetime import timedelta
import sqlalchemy as sa
from pydantic import BaseModel, ConfigDict, Field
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
    import os
    from ipaddress import ip_address

    def addresses(name):
        return {
            str(ip_address(a.strip()))
            for a in os.getenv(name, "").split(",")
            if a.strip()
        }

    trusted = addresses("TRUSTED_IPS")
    blocked = addresses("BAD_IPS") - trusted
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
            e.c.action.in_(["login", "4624", "4625"]),
            e.c.outcome.in_(["failure", "success"]),
        )
    )
    from .web_rules import inspect_web

    inspect_web(c, batch, version, span, trusted)
    if trusted:
        query = query.where(sa.or_(e.c.src_ip.is_(None), e.c.src_ip.not_in(trusted)))
    if blocked:
        hits = {}
        for x in c.execute(
            sa.select(e).join(r).where(r.c.batch == batch, e.c.src_ip.in_(blocked))
        ):
            collect(
                hits,
                dict(
                    version=version,
                    dimension="src_ip",
                    group_key=str(x.src_ip),
                    anchor=x.raw_id,
                    occurred_at=x.occurred_at,
                ),
                "listed_ip",
                1,
                75,
                [],
                0,
            )
        persist(c, hits)
    fresh = c.execute(query.where(r.c.batch == batch)).all()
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

    persist(c, matches)


def collect(matches, base, rule, threshold, weight, failures, size):
    # Both dimensions may explain the same trigger.
    key = (rule, base["anchor"])
    if key not in matches:
        matches[key] = (base, [], [], threshold, weight)
    _, groups, ids, _, _ = matches[key]
    groups.append([base["dimension"], base["group_key"]])
    # Store only offsets into each group's shared event sequence.
    ids.append((failures, len(failures) - size, len(failures)))


def persist(c, matches):
    from .schema_v5 import cases

    if not matches:
        return
    version = next(iter(matches.values()))[0]["version"]
    active = {}
    closed = set()
    for row in c.execute(
        sa.select(cases, alerts.c.rule)
        .join(alerts)
        .where(alerts.c.version == version)
        .order_by(cases.c.id)
    ):
        if row.status == "closed":
            closed.update(
                (row.rule, i)
                for i in c.scalars(
                    sa.select(links.c.raw_id).where(links.c.alert_id == row.id)
                )
            )
        else:
            for d, k in row.groups:
                active[row.rule, d, k] = row.id
    pending = {}
    covered = {}
    for key, (base, groups, ids, threshold, weight) in matches.items():
        rule, anchor = key
        if key in closed:
            continue
        aid = next(
            (active[rule, d, k] for d, k in groups if (rule, d, k) in active), None
        )
        if aid is None:
            aid = c.execute(
                alerts.insert().values(**base, rule=rule, threshold=threshold)
            ).inserted_primary_key[0]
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
    for aid, (rule, groups, ids, threshold, weight) in pending.items():
        old = c.execute(sa.select(cases).where(cases.c.id == aid)).first()
        if old:
            groups += [g for g in old.groups if g not in groups]
            ids.difference_update(
                c.scalars(sa.select(links.c.raw_id).where(links.c.alert_id == aid))
            )
        if not ids:
            continue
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
        if rule == "listed_ip" or rule.startswith("web_"):
            metric = sa.func.count()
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
        c.execute(
            alerts.update()
            .where(alerts.c.id == aid)
            .values(
                anchor=anchor,
                occurred_at=last,
                observed=count,
                **risk(weight, count, threshold),
            )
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

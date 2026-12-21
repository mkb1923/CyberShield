import csv
import io
from datetime import date, datetime, timedelta, timezone
from typing import Literal
import sqlalchemy as sa
from fastapi import HTTPException, Response
from .insights import ins, e, alerts
from .schema_v5 import cases


def safe(value):
    s = str(value if value is not None else "")
    return (
        "'" + s
        if s.lstrip().startswith(("=", "+", "-", "@"))
        or s.startswith(("\t", "\r", "\n"))
        else s
    )


def register(m):
    register_summary(m)

    @m.app.get("/api/insights")
    def insights():
        with m.db.connect() as c:
            q = (
                sa.select(ins, e.c.src_ip, e.c.occurred_at)
                .join(e)
                .order_by(e.c.occurred_at.desc(), ins.c.raw_id.desc())
            )
            ips = (
                sa.select(
                    e.c.src_ip,
                    sa.func.count().label("events"),
                    sa.func.min(e.c.occurred_at).label("first"),
                    sa.func.max(e.c.occurred_at).label("last"),
                    ins.c.location,
                    ins.c.reputation,
                )
                .select_from(e.join(ins))
                .where(e.c.src_ip.is_not(None))
                .group_by(e.c.src_ip, ins.c.location, ins.c.reputation)
                .order_by(sa.func.count().desc())
                .limit(20)
            )
            last = sa.func.max(e.c.occurred_at)
            clusters = (
                sa.select(
                    e.c.src_ip,
                    ins.c.reason,
                    sa.func.count().label("events"),
                    sa.func.max(ins.c.score).label("score"),
                    last.label("occurred_at"),
                )
                .select_from(e.join(ins))
                .where(ins.c.score > 0)
                .group_by(e.c.src_ip, ins.c.reason)
                .order_by(last.desc())
                .limit(30)
            )
            return dict(
                latest=c.execute(q.limit(1)).mappings().first(),
                clusters=c.execute(clusters).mappings().all(),
                findings=c.execute(q.where(ins.c.score > 0).limit(30)).mappings().all(),
                ips=c.execute(ips).mappings().all(),
            )

    @m.app.get("/api/reports")
    def report(start: date, end: date, format: Literal["csv", "pdf"]):
        if start > end or end == date.max:
            raise HTTPException(422, "Geçersiz tarih aralığı")
        lower = datetime.combine(start, datetime.min.time(), timezone.utc)
        upper = datetime.combine(end, datetime.min.time(), timezone.utc) + timedelta(
            days=1
        )
        with m.db.connect() as c:
            records = c.execute(
                sa.select(
                    alerts.c.id,
                    cases.c.last_seen,
                    alerts.c.rule,
                    alerts.c.group_key,
                    alerts.c.score,
                    cases.c.status,
                    cases.c.owner,
                    alerts.c.risk,
                )
                .join(cases)
                .where(cases.c.last_seen >= lower, cases.c.last_seen < upper)
                .order_by(cases.c.last_seen.desc(), alerts.c.id)
                .limit(10001)
            ).all()
        if len(records) > 10000:
            raise HTTPException(
                422, "10.000 vaka sınırı aşıldı. Tarih aralığını daraltın."
            )
        rows = [
            [
                "ID",
                "Son görülme UTC",
                "Kural",
                "Grup",
                "Puan",
                "Durum",
                "Sorumlu",
                "IP riski",
                "Anomali",
            ]
        ]
        for a in records:
            rows.append(
                [
                    a.id,
                    a.last_seen.strftime("%Y-%m-%d %H:%M:%S"),
                    a.rule,
                    a.group_key,
                    a.score,
                    a.status,
                    a.owner,
                    a.risk.get("ip_reputation"),
                    a.risk.get("anomaly"),
                ]
            )
        headers = {
            "Content-Disposition": f'attachment; filename="CyberShield-{start}-{end}.{format}"',
            "Cache-Control": "no-store",
        }
        if format == "csv":
            buf = io.StringIO()
            csv.writer(buf).writerows([safe(v) for v in row] for row in rows)
            return Response(
                buf.getvalue().encode("utf-8-sig"),
                media_type="text/csv",
                headers=headers,
            )
        from reportlab.pdfgen.canvas import Canvas
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        import reportlab
        from pathlib import Path
        import textwrap

        pdfmetrics.registerFont(
            TTFont("Vera", str(Path(reportlab.__file__).parent / "fonts/Vera.ttf"))
        )
        out = io.BytesIO()
        doc = Canvas(out, pagesize=(842, 595))

        def page():
            doc.setFillColorRGB(0.06, 0.2, 0.35)
            doc.setFont("Vera", 15)
            doc.drawString(
                28,
                558,
                f"CyberShield   /   Vaka raporu     {start} — {end}     ·     {len(records)} vaka",
            )
            doc.setFont("Vera", 8)
            doc.drawRightString(810, 558, str(doc.getPageNumber()))
            for x, title in zip(xs, rows[0]):
                doc.drawString(x, 530, title)
            doc.line(28, 522, 810, 522)
            return 505

        xs = [28, 78, 190, 330, 504, 545, 620, 720, 774]
        y = page()
        if not records:
            doc.drawString(28, y, "Bu aralıkta vaka yok.")
        for row in rows[1:]:
            cells = [
                textwrap.wrap(str(v if v is not None else "—"), w)
                for v, w in zip(row, [9, 20, 25, 21, 4, 14, 12, 5, 5])
            ]
            for i in range(max(map(len, cells))):
                if y < 30:
                    doc.showPage()
                    y = page()
                for x, cell in zip(xs, cells):
                    if i < len(cell):
                        doc.drawString(x, y, cell[i])
                y -= 11
            y -= 7
        doc.save()
        return Response(out.getvalue(), media_type="application/pdf", headers=headers)


def summary_data(c, lower, upper):
    """Executive / threat / risk / activity summary from stored data."""
    from collections import Counter
    from .catalog import TERMINAL, describe
    from .schema_v3 import b as batches_t, r as raw_t
    from .schema_v8 import actions, alerts as ax, cases as cx

    # Periods follow event time, like the incident report above.
    detected = ax.c.occurred_at
    rows = c.execute(
        sa.select(
            ax.c.id,
            ax.c.rule,
            ax.c.severity,
            ax.c.confidence,
            ax.c.group_key,
            ax.c.dimension,
            sa.func.coalesce(ax.c.risk_score, ax.c.score).label("risk"),
            cx.c.status,
            cx.c.parent,
            cx.c.verdict,
            cx.c.closed_at,
            detected.label("detected"),
        )
        .join(cx, cx.c.id == ax.c.id)
        .where(detected >= lower, detected < upper, ax.c.rule != "manual_report")
    ).all()
    events = (
        c.scalar(
            sa.select(sa.func.count()).where(
                e.c.occurred_at >= lower, e.c.occurred_at < upper
            )
        )
        or 0
    )
    batches = (
        c.scalar(
            sa.select(sa.func.count())
            .select_from(batches_t)
            .where(batches_t.c.received >= lower, batches_t.c.received < upper)
        )
        or 0
    )
    lines = (
        c.scalar(
            sa.select(sa.func.count())
            .select_from(raw_t.join(batches_t))
            .where(batches_t.c.received >= lower, batches_t.c.received < upper)
        )
        or 0
    )
    auth = dict(
        c.execute(
            sa.select(e.c.outcome, sa.func.count())
            .where(
                e.c.occurred_at >= lower,
                e.c.occurred_at < upper,
                e.c.action.in_(["login", "4624", "4625"]),
            )
            .group_by(e.c.outcome)
        ).all()
    )
    sev = Counter(x.severity for x in rows)
    by_rule = Counter(x.rule for x in rows)
    sources = Counter(x.group_key for x in rows if x.dimension == "src_ip")
    top = [x for x in rows if x.parent is None]
    closed = [x for x in top if x.status in TERMINAL]
    buckets = Counter(
        "Kritik (75–100)"
        if x.risk >= 75
        else "Yüksek (50–74)"
        if x.risk >= 50
        else "Orta (25–49)"
        if x.risk >= 25
        else "Düşük (0–24)"
        for x in rows
    )
    resp = dict(
        c.execute(
            sa.select(actions.c.status, sa.func.count())
            .where(actions.c.requested_at >= lower, actions.c.requested_at < upper)
            .group_by(actions.c.status)
        ).all()
    )
    recs = Counter()
    for rule, n in by_rule.items():
        for rec in describe(rule)["recommendations"]:
            recs[rec] += n
    crit_open = sum(
        1 for x in top if x.severity == "Kritik" and x.status not in TERMINAL
    )
    return dict(
        period=dict(start=lower, end=upper),
        totals=dict(
            events=events,
            batches=batches,
            lines=lines,
            alerts=len(rows),
            incidents=len(top),
            closed=len(closed),
            critical_open=crit_open,
            false_positive=sum(
                1 for x in closed if x.verdict in ("false_positive", "benign")
            ),
            failed_logins=auth.get("failure", 0),
            successful_logins=auth.get("success", 0),
        ),
        severity=dict(sev),
        rules=[
            dict(rule=k, title=describe(k)["title"], alerts=n)
            for k, n in by_rule.most_common()
        ],
        sources=[dict(ip=k, alerts=n) for k, n in sources.most_common(10)],
        risk=dict(buckets),
        responses=resp,
        recommendations=[k for k, _ in recs.most_common(6)],
        executive=(
            f"{len(rows)} alarm ve {len(top)} vaka kaydedildi; {crit_open} kritik vaka açık. "
            f"{len(closed)} vaka çözüldü/kapandı. En sık kural: "
            f"{describe(by_rule.most_common(1)[0][0])['title'] if by_rule else '—'}."
        ),
    )


def register_summary(m):
    import json
    from .pdf import render

    @m.app.get("/api/reports/summary")
    def summary(
        start: date,
        end: date,
        format: Literal["json", "csv", "pdf"] = "json",
        kind: Literal["executive", "threats", "risk", "activity"] = "executive",
    ):
        if start > end or end == date.max or (end - start).days > 366:
            raise HTTPException(422, "Geçersiz tarih aralığı (en fazla 366 gün)")
        lower = datetime.combine(start, datetime.min.time(), timezone.utc)
        upper = datetime.combine(end, datetime.min.time(), timezone.utc) + timedelta(
            days=1
        )
        with m.db.connect() as c:
            data = summary_data(c, lower, upper)
        name = f"CyberShield-{kind}-{start}-{end}.{format}"
        headers = {"Content-Disposition": f'attachment; filename="{name}"'}
        if format == "json":
            return Response(
                json.dumps(data, default=str, ensure_ascii=False),
                media_type="application/json",
                headers=headers,
            )
        t = data["totals"]
        sections = {
            "executive": [
                dict(heading="Yönetici özeti", paragraphs=[data["executive"]]),
                dict(
                    heading="Temel göstergeler",
                    table=[["Gösterge", "Değer"]] + [[k, v] for k, v in t.items()],
                ),
                dict(
                    heading="Önerilen öncelikler",
                    paragraphs=[f"• {x}" for x in data["recommendations"]] or ["—"],
                ),
            ],
            "threats": [
                dict(
                    heading="Kurallara göre alarmlar",
                    table=[["Kural", "Alarm"]]
                    + [[x["title"], x["alerts"]] for x in data["rules"]],
                ),
                dict(
                    heading="Önem dağılımı",
                    table=[["Önem", "Alarm"]]
                    + [[k, v] for k, v in data["severity"].items()],
                ),
                dict(
                    heading="En çok alarm üreten kaynaklar",
                    table=[["IP", "Alarm"]]
                    + [[x["ip"], x["alerts"]] for x in data["sources"]],
                ),
            ],
            "risk": [
                dict(
                    heading="Risk kategorileri",
                    table=[["Kategori", "Alarm"]]
                    + [[k, v] for k, v in data["risk"].items()],
                ),
                dict(
                    heading="Yanıt eylemleri",
                    table=[["Durum", "Adet"]]
                    + [[k, v] for k, v in data["responses"].items()],
                ),
            ],
            "activity": [
                dict(
                    heading="Güvenlik etkinliği",
                    table=[["Gösterge", "Değer"]]
                    + [
                        [k, t[k]]
                        for k in (
                            "events",
                            "batches",
                            "lines",
                            "failed_logins",
                            "successful_logins",
                        )
                    ],
                ),
            ],
        }[kind]
        if format == "csv":
            rows = [["Bölüm", "Anahtar", "Değer"]]
            for s in sections:
                for p in s.get("paragraphs", []):
                    rows.append([s["heading"], "", p])
                for row in (s.get("table") or [])[1:]:
                    rows.append([s["heading"], row[0], row[1]])
            from .util import csv_bytes

            return Response(csv_bytes(rows), media_type="text/csv", headers=headers)
        titles = dict(
            executive="Yönetici özeti",
            threats="Tehdit özeti",
            risk="Risk değerlendirmesi",
            activity="Güvenlik etkinliği raporu",
        )
        pdf = render(
            f"CyberShield · {titles[kind]}",
            [
                f"Dönem: {start} — {end} (UTC, iki gün dahil)",
                f"Oluşturma: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
            ],
            sections,
        )
        return Response(pdf, media_type="application/pdf", headers=headers)

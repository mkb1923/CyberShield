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
            return dict(
                latest=c.execute(q.limit(1)).mappings().first(),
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
            "X-Report-Count": str(len(records)),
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

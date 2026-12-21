"""Small PDF renderer shared by incident and summary reports."""

import io
from pathlib import Path


def render(title, meta, sections):
    """sections: list of dict(heading, paragraphs=[str], table=[[...]])"""
    import reportlab
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
    from xml.sax.saxutils import escape

    fonts = Path(reportlab.__file__).parent / "fonts"
    for name in ("Vera", "VeraBd"):
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, str(fonts / f"{name}.ttf")))
    body = ParagraphStyle("b", fontName="Vera", fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9.5)
    h1 = ParagraphStyle(
        "h1",
        fontName="VeraBd",
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#0b2a4a"),
    )
    h2 = ParagraphStyle(
        "h2",
        fontName="VeraBd",
        fontSize=11,
        leading=15,
        spaceBefore=10,
        spaceAfter=4,
        textColor=colors.HexColor("#0b2a4a"),
    )
    out = io.BytesIO()

    def footer(canvas, doc):
        canvas.setFont("Vera", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(
            15 * mm,
            10 * mm,
            "CyberShield · Gizli · Kayıtlı uygulama verisinden üretilmiştir",
        )
        canvas.drawRightString(195 * mm, 10 * mm, str(doc.page))

    doc = SimpleDocTemplate(
        out,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title=title,
    )
    flow = [Paragraph(escape(title), h1), Spacer(1, 4)]
    for line in meta:
        flow.append(Paragraph(escape(str(line)), small))
    for s in sections:
        flow.append(Paragraph(escape(s["heading"]), h2))
        for p in s.get("paragraphs", []):
            flow.append(Paragraph(escape(str(p)), body))
        rows = s.get("table")
        if rows:
            data = [
                [Paragraph(escape("" if v is None else str(v)), small) for v in row]
                for row in rows
            ]
            t = Table(data, repeatRows=1, hAlign="LEFT")
            t.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e6edf5")),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b8c4d2")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            flow.append(t)
        elif "table" in s:
            flow.append(Paragraph("Kayıt yok.", body))
    doc.build(flow, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()

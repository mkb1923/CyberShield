import csv
import io
from datetime import datetime, timezone


def aware(value):
    if isinstance(value, datetime) and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def plain(row):
    data = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
    for k, v in data.items():
        data[k] = aware(v)
        if k in ("src_ip",) and v is not None:
            data[k] = str(v)
    return data


def safe(value):
    """Neutralise spreadsheet formulas in CSV cells."""
    s = str(value if value is not None else "")
    return (
        "'" + s
        if s.lstrip().startswith(("=", "+", "-", "@"))
        or s.startswith(("\t", "\r", "\n"))
        else s
    )


def csv_bytes(rows):
    buf = io.StringIO()
    csv.writer(buf).writerows([safe(v) for v in row] for row in rows)
    return buf.getvalue().encode("utf-8-sig")

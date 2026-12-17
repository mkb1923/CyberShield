from urllib.parse import unquote
import sqlalchemy as sa
from .schema_v3 import e, r, b
from .detection import collect, persist


def inspect_web(c, batch, version, span, trusted):
    q = (
        sa.select(e, r.c.batch)
        .select_from(e.join(r).join(b))
        .where(b.c.kind == "nginx")
    )
    fresh = c.execute(q.where(r.c.batch == batch)).all()
    if not fresh:
        return
    matches = {}
    for ip in {x.src_ip for x in fresh if x.src_ip and str(x.src_ip) not in trusted}:
        stamps = [x.occurred_at for x in fresh if x.src_ip == ip]
        window = []
        for x in c.execute(
            q.where(
                e.c.src_ip == ip,
                e.c.occurred_at.between(min(stamps) - span, max(stamps) + span),
            ).order_by(e.c.occurred_at, e.c.raw_id)
        ):
            parts = x.attributes["request"].split()
            if len(parts) < 2:
                continue
            path = unquote(parts[1].split("?")[0]).lower()
            window = [i for i in window if i[0].occurred_at >= x.occurred_at - span]
            window.append((x, path))

            def add(name, items, n, w):
                if any(i.batch == batch for i in items):
                    base = dict(
                        version=version,
                        dimension="src_ip",
                        group_key=str(ip),
                        anchor=x.raw_id,
                        occurred_at=x.occurred_at,
                    )
                    collect(
                        matches, base, name, n, w, [i.raw_id for i in items], len(items)
                    )

            if any(
                k in path
                for k in ("../", "/.env", "/.git/", "/etc/passwd", "/wp-config.php")
            ):
                add("web_path", [x], 1, 75)
            denied = [i for i, p in window if i.attributes["status"] in (401, 403)]
            if len(denied) >= 5 and denied[-1] == x:
                add("web_denied", denied, 5, 50)
            scan = {
                p: i for i, p in window if i.attributes["status"] in (401, 403, 404)
            }
            if len(scan) >= 8 and scan.get(path) == x:
                add("web_scan", list(scan.values()), 8, 55)
    persist(c, matches)

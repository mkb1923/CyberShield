import argparse
from datetime import datetime, timezone
from uuid import uuid4
from .main import db, reset_factor, a, HTTPException

parser = argparse.ArgumentParser(description="TOTP ve tüm oturumları sıfırla")
parser.add_argument("username")
name = parser.parse_args().username.lower()
with db.begin() as c:
    try:
        reset_factor(c, name)
    except HTTPException as exc:
        raise SystemExit(exc.detail) from None
    c.execute(
        a.insert().values(
            at=datetime.now(timezone.utc),
            actor="terminal",
            target=name,
            action="RESET TOTP",
            ip="local",
            status=200,
            request_id=str(uuid4()),
        )
    )
print("TOTP kapatıldı. Yeniden kurulum gerekli.")

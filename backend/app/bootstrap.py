from getpass import getpass
from uuid import uuid4
from datetime import datetime, timezone
import sqlalchemy as sa
from .main import db, Create, add_user, u, a, settings
from .tenancy import scope

name = input("Admin username: ")
pw = getpass("Password (12-128 characters): ")
if pw != getpass("Repeat: "):
    raise SystemExit("Passwords differ")
try:
    data = Create(name=name, password=pw, role="Admin")
except ValueError:
    raise SystemExit("Invalid username or password length") from None
with scope(1), db.begin() as c:
    c.execute(sa.select(settings.c.id).with_for_update())
    if c.scalar(sa.select(u.c.id)):
        raise SystemExit("Already initialized")
    add_user(c, data)
    c.execute(
        a.insert().values(
            at=datetime.now(timezone.utc),
            actor="bootstrap",
            target=name.lower(),
            action="CREATE ADMIN",
            ip="local",
            status=200,
            request_id=str(uuid4()),
        )
    )
print(
    "Admin created. To allow this user to create organizations run (owner role):\n"
    "  docker compose run --rm migrate python -m app.maintenance platform-admin "
    + name.lower()
)

"""Run only inside the isolated CI Compose stack."""

import os
import secrets
import json
from urllib.request import Request, urlopen, build_opener, HTTPCookieProcessor
from urllib.error import HTTPError
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from app.main import db, cache, add_user, Create
from app.tenancy import scope

assert cache.ping()
with scope(1), db.begin() as c:
    for privilege in ("DELETE", "UPDATE", "TRUNCATE"):
        assert not c.scalar(
            text("SELECT has_table_privilege(current_user,'audit_log',:p)"),
            {"p": privilege},
        )
    assert c.scalar(text("SELECT retention_days FROM settings")) == 90
for statement in (
    "DELETE FROM audit_log WHERE false",
    "UPDATE audit_log SET status=200 WHERE false",
):
    try:
        with db.begin() as c:
            c.exec_driver_sql(statement)
    except ProgrammingError as e:
        assert e.orig.sqlstate == "42501"
    else:
        raise AssertionError("Mutable audit log")
password = secrets.token_urlsafe()
with db.begin() as c:
    add_user(c, Create(name="ci_admin", role="Admin", password=password))

http = build_opener(HTTPCookieProcessor())
base = "http://web/api/"
headers = {
    "Origin": os.environ["ORIGIN"],
    "X-CSRF": "1",
    "Content-Type": "application/json",
}


def post(path, data):
    return http.open(
        Request(base + path, json.dumps(data).encode(), headers), timeout=10
    )


assert urlopen("http://web/", timeout=10).status == 200
assert post("login", dict(name="ci_admin", password=password)).status == 200
assert json.load(http.open(base + "me"))["role"] == "Admin"
assert json.load(http.open(base + "audit"))[0]["actor"] == "ci_admin"
assert post("logout", {}).status == 200
try:
    http.open(base + "me")
except HTTPError as e:
    assert e.code == 401
else:
    raise AssertionError("Session not revoked")

print(password)

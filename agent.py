import os, sqlite3, time, subprocess, json, urllib.request, urllib.parse, sys
import logging
import urllib.error


REJECTIONS = {
    "empty_line": 422,
    "invalid_utf8": 422,
    "null_byte": 422,
    "line_too_long": 413,
}


def poll(db, source, kind, url):
    pos = db.execute("select pos from cursor").fetchone()[0]

    def save(mark, data):
        with db:
            db.execute("insert into spool(body) values(?)", (data,))
            db.execute("update cursor set pos=?", (mark,))

    if source.startswith("event:"):
        cmd = (
            """[Console]::OutputEncoding=[Text.Encoding]::UTF8
Get-WinEvent -LogName $env:CHANNEL -FilterXPath "*[System[EventRecordID > """
            + str(int(pos or 0))
            + """]]" -Oldest -MaxEvents 500 | ForEach-Object {
$d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object {if($_.Name){$d[$_.Name]=$_.'#text'}}
@{RecordId=$_.RecordId;Id=$_.Id;TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o');MachineName=$_.MachineName;EventData=$d} | ConvertTo-Json -Compress -Depth 5
}"""
        )
        for line in subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-Command", cmd],
            env=dict(os.environ, CHANNEL=source[6:]),
        ).splitlines():
            save(str(json.loads(line)["RecordId"]), line)
    else:
        with open(source, "rb") as f:
            st = os.fstat(f.fileno())
            ident, offset = json.loads(pos or "[0,0]")
            if st.st_ino == ident and st.st_size >= offset:
                f.seek(offset)
            for _ in range(500):
                line = f.readline()
                if not line.endswith(b"\n"):
                    break
                save(json.dumps([st.st_ino, f.tell()]), line)
    for key, body in db.execute(
        "select id,body from spool order by id limit 500"
    ).fetchall():
        req = urllib.request.Request(
            url
            + "/api/ingest?"
            + urllib.parse.urlencode(dict(kind=kind, zone=os.getenv("ZONE", "UTC"))),
            body,
            {"Authorization": "Bearer " + os.environ["TOKEN"]},
        )
        reason = None
        try:
            with urllib.request.build_opener(NoRedirect).open(req, timeout=5) as res:
                if res.status != 202 or not json.load(res).get("id"):
                    raise ValueError("ingest")
        except urllib.error.HTTPError as exc:
            with exc:
                reason = (exc.headers or {}).get("X-Ingest-Rejection")
                # A proxy may enforce the API's 1 MiB cap before validation.
                if exc.code == 413 and len(body) > 1048576:
                    reason = "body_too_large"
                elif REJECTIONS.get(reason) != exc.code:
                    raise
        with db:
            if reason:
                db.execute(
                    "insert into rejected(spool_id,body,reason) values(?,?,?)",
                    (key, body, reason),
                )
            db.execute("delete from spool where id=?", (key,))
        if reason:
            logging.warning("Kayıt reddedildi: spool_id=%s reason=%s", key, reason)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def connect(path):
    db = sqlite3.connect(path)
    db.executescript(
        """
        create table if not exists cursor(pos text);
        insert into cursor select '' where not exists(select 1 from cursor);
        create table if not exists spool(id integer primary key,body blob);
        create table if not exists rejected(
            id integer primary key, spool_id integer not null, body blob not null,
            reason text not null, rejected_at text not null default current_timestamp
        );
        """
    )
    return db


if __name__ == "__main__":
    url, kind, source, path = sys.argv[1:]
    if not url.startswith("https://"):
        raise ValueError("HTTPS")
    db = connect(path)
    with db:
        db.execute("create table if not exists config(binding text unique)")
        binding = json.dumps([url, kind, source])
        if db.execute("select binding from config").fetchone() not in (
            None,
            (binding,),
        ):
            raise ValueError("state")
        db.execute("insert or ignore into config values(?)", (binding,))
    while True:
        try:
            poll(db, source, kind, url)
        except Exception as exc:
            print(exc, file=sys.stderr)
        time.sleep(2)

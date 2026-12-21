"""Bounded, offline STIX 2.1 exchange. No external references are fetched."""

import json
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from uuid import UUID

import sqlalchemy as sa
import stix2
from fastapi import HTTPException, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from .intel import IocIn, upsert, iocs
from .tenancy import ORG
from .util import aware

MAX_BYTES = 1024 * 1024
TYPES = {"indicator", "malware", "attack-pattern", "relationship"}
meta = sa.MetaData()
C = sa.Column
objects = sa.Table(
    "stix_objects",
    meta,
    C("org_id", sa.Integer, primary_key=True),
    C("bundle", sa.String(50), primary_key=True),
    C("oid", sa.String(80), primary_key=True),
    C("pos", sa.Integer, nullable=False),
    C("modified", sa.DateTime(timezone=True), nullable=False),
    C("payload", sa.JSON, nullable=False),
)
sa.Index("ix_stix_version", objects.c.org_id, objects.c.oid, objects.c.modified)


def install(c):
    meta.create_all(c)
    if c.dialect.name != "postgresql":
        return
    c.exec_driver_sql("""
        ALTER TABLE stix_objects ENABLE ROW LEVEL SECURITY;
        ALTER TABLE stix_objects FORCE ROW LEVEL SECURITY;
        DO $$ BEGIN
          IF NOT EXISTS (SELECT FROM pg_policy WHERE polrelid='stix_objects'::regclass AND polname='tenant_isolation') THEN
            CREATE POLICY tenant_isolation ON stix_objects
              USING (cs_org() = -1 OR org_id = cs_org())
              WITH CHECK (org_id=cs_org() OR (cs_org()=-1 AND org_id>0));
          END IF;
          IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='stix_objects'::regclass AND conname='stix_org_fk') THEN
            ALTER TABLE stix_objects ADD CONSTRAINT stix_org_fk FOREIGN KEY(org_id) REFERENCES organizations(id);
          END IF;
        END $$;
        GRANT SELECT, INSERT ON stix_objects TO shield;
    """)


def require(ok, message):
    if not ok:
        raise HTTPException(422, message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON field")
    return obj


def check_id(value, kind):
    require(
        isinstance(value, str) and value.startswith(kind + "--"),
        "Invalid " + kind + " id",
    )
    u = UUID(value.split("--", 1)[1])
    require(value == kind + "--" + str(u) and u.version == 4, "Expected STIX UUIDv4")


def timestamp(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", value),
        "Invalid UTC timestamp",
    )
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def indicator(o):
    require(
        o.get("pattern_type") == "stix" and o.get("pattern_version", "2.1") == "2.1",
        "Only STIX 2.1 patterns supported",
    )
    start = timestamp(o.get("valid_from"))
    end = timestamp(o["valid_until"]) if "valid_until" in o else None
    require(
        start <= datetime.now(timezone.utc) and (not end or end > start),
        "Invalid or future validity interval",
    )
    match = re.fullmatch(
        r"\[\s*(file:hashes\.(?:MD5|'SHA-1'|'SHA-256')|ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|user-account:account_login)\s*=\s*'([^'\\\r\n]{1,512})'\s*\]",
        o.get("pattern", ""),
    )
    require(match, "Expected one supported equality indicator")
    path, value = match.groups()
    kind = {
        "file:hashes.MD5": "md5",
        "file:hashes.'SHA-1'": "sha1",
        "file:hashes.'SHA-256'": "sha256",
        "domain-name:value": "domain",
        "url:value": "url",
        "user-account:account_login": "account",
    }.get(path, "ip")
    require(value == value.strip() and bool(value), "Empty or padded indicator")
    if kind == "ip":
        require(ip_address(value).version == int(path[3]), "Address family mismatch")
    if kind == "domain":
        require(
            re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", value), "Invalid domain"
        )
    if kind == "url":
        require(
            re.fullmatch(r"https?://[^\s/]+(?:/\S*)?", value), "Expected HTTP(S) URL"
        )
    return IocIn(
        kind=kind,
        value=value,
        confidence=o.get("confidence", 80),
        description=o.get("description", "")[:500],
        days=None,
    ).model_copy(update={"source": "cybershield:stix:" + o["id"]}), end


def validate(raw):
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        require(
            isinstance(data, dict) and data.get("type") == "bundle",
            "Expected STIX bundle",
        )
        check_id(data.get("id"), "bundle")
        items = data.get("objects")
        require(
            isinstance(items, list) and 1 <= len(items) <= 500,
            "Expected 1 to 500 objects",
        )
        ids = set()
        mapped = {}
        for o in items:
            require(
                isinstance(o, dict)
                and o.get("type") in TYPES
                and o.get("spec_version") == "2.1",
                "Unsupported object type or version",
            )
            check_id(o.get("id"), o["type"])
            require(o["id"] not in ids, "Duplicate object id")
            ids.add(o["id"])
            require(
                timestamp(o.get("modified")) >= timestamp(o.get("created")),
                "modified precedes created",
            )
            require(
                type(o.get("revoked", False)) is bool
                and type(o.get("confidence", 0)) is int
                and 0 <= o.get("confidence", 0) <= 100,
                "Invalid confidence or revoked flag",
            )
            if o["type"] == "indicator":
                mapped[o["id"]] = indicator(o)
            if o["type"] == "malware":
                require(type(o.get("is_family")) is bool, "Missing malware is_family")
        for o in items:
            if o["type"] == "relationship":
                require(
                    {o["source_ref"], o["target_ref"]} <= ids,
                    "Relationship references missing object",
                )
        stix2.parse(data, version="2.1", allow_custom=False)
        return data, mapped
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            422, "Invalid STIX 2.1 fields, identifier, pattern or timestamp"
        ) from None


def store(m, req, raw, org):
    data, mapped = validate(raw)
    bid = data["id"]
    with m.db.begin() as c:
        if c.dialect.name == "postgresql":
            c.exec_driver_sql("SELECT pg_advisory_xact_lock(7312,%s)", (org,))
        tenant = objects.c.org_id == org
        if c.scalar(
            sa.select(objects.c.oid).where(tenant, objects.c.bundle == bid).limit(1)
        ):
            raise HTTPException(409, "Bundle already imported")
        previous = {}
        ids = [o["id"] for o in data["objects"]]
        for row in c.execute(
            sa.select(objects)
            .where(tenant, objects.c.oid.in_(ids))
            .order_by(objects.c.modified.desc())
        ):
            previous.setdefault(row.oid, row)
        rows = []
        for pos, o in enumerate(data["objects"]):
            oid = o["id"]
            modified = timestamp(o["modified"])
            prior = previous.get(oid)
            if (
                prior
                and prior.payload != o
                and (
                    modified <= aware(prior.modified)
                    or prior.payload.get("revoked")
                    or prior.payload["created"] != o["created"]
                )
            ):
                raise HTTPException(409, "Stale or conflicting STIX version")
            if oid in mapped and (not prior or prior.payload != o):
                value, end = mapped[oid]
                c.execute(
                    iocs.update()
                    .where(iocs.c.source == value.source)
                    .values(active=False)
                )
                if not o.get("revoked") and (
                    not end or end > datetime.now(timezone.utc)
                ):
                    iid = upsert(c, value, req.state.actor)
                    if end:
                        c.execute(
                            iocs.update().where(iocs.c.id == iid).values(expires=end)
                        )
            rows.append(
                dict(
                    org_id=org,
                    bundle=bid,
                    oid=oid,
                    pos=pos,
                    modified=modified,
                    payload=o,
                )
            )
        c.execute(objects.insert(), rows)
        req.state.target = bid
        m.record(c, req, 200)
    req.state.logged = True
    return dict(id=bid, objects=len(rows), indicators=len(mapped))


def register(m):
    @m.app.post("/api/intel/stix")
    async def ingest(req: Request, preview: bool = False):
        content = bytearray()
        async for part in req.stream():
            if len(content) + len(part) > MAX_BYTES:
                raise HTTPException(413, "STIX limit 1 MiB")
            content.extend(part)
        if preview:
            data, mapped = await run_in_threadpool(validate, content)
            return dict(
                preview=True,
                objects=len(data["objects"]),
                indicators=len(mapped),
                kinds=sorted({x.kind for x, _ in mapped.values()}),
            )
        return await run_in_threadpool(store, m, req, content, ORG.get())

    @m.app.get("/api/intel/stix/{bid}")
    def export(bid: str):
        try:
            check_id(bid, "bundle")
        except ValueError:
            raise HTTPException(422, "Invalid bundle id") from None
        with m.db.connect() as c:
            items = c.scalars(
                sa.select(objects.c.payload)
                .where(objects.c.org_id == ORG.get(), objects.c.bundle == bid)
                .order_by(objects.c.pos)
            ).all()
        if not items:
            raise HTTPException(404, "Bundle not found")
        return Response(
            json.dumps(
                dict(type="bundle", id=bid, objects=items),
                ensure_ascii=False,
                separators=(",", ":"),
            ),
            media_type="application/stix+json;version=2.1",
        )

"""Signed audit snapshots. The verifier requires only Python and cryptography."""

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

LIMIT = 32 * 1024 * 1024
FIELDS = "id at actor action target ip status request_id org_id category resource changes".split()


def canonical(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def verify(bundle, key, org):
    data = bundle["payload"]
    if (
        not isinstance(key, Ed25519PublicKey)
        or data["format"] != "cybershield.audit.v1"
        or data["org"] != org
    ):
        raise ValueError("Key, format or tenant mismatch")
    rows = data["records"]
    if not rows or data["count"] != len(rows):
        raise ValueError("Missing audit records")
    seq = data["first"]
    prev = data["anchor"]
    if seq < 1 or (seq == 1 and prev != "0" * 64):
        raise ValueError("Invalid initial anchor")
    for row in rows:
        if row["chain_seq"] != seq:
            raise ValueError(f"Gap or reordering at sequence {seq}")
        if row["org_id"] != org or row["prev_hash"] != prev:
            raise ValueError(f"Tenant or link mismatch at sequence {seq}")
        # Migration 010 uses concat_ws (nulls omitted), with final
        # optional fields explicitly coalesced to empty strings.
        fields = [
            str(row[k]) if row[k] is not None else ""
            for k in FIELDS
            if row[k] is not None or k in ("category", "resource", "changes")
        ]
        prev = hashlib.sha256("|".join([prev, *fields]).encode()).hexdigest()
        if row["hash"] != prev:
            raise ValueError(f"Record mismatch at sequence {seq}")
        seq += 1
    if prev != data["head"]:
        raise ValueError("Head mismatch")
    key.verify(bytes.fromhex(bundle["signature"]), canonical(data))
    return dict(
        intact=True,
        org=org,
        checked=len(rows),
        first=data["first"],
        last=seq - 1,
        head=prev,
    )


def register(m):
    from fastapi import HTTPException, Response
    from .maintenance import audit_verify
    from .tenancy import ORG

    @m.app.get("/api/audit/bundle")
    def export():
        org = ORG.get()
        path = os.getenv("CS_AUDIT_SIGNING_KEY")
        if not path or m.db.dialect.name != "postgresql" or org <= 0:
            raise HTTPException(503, "Audit signing unavailable")
        try:
            key = pem.load_pem_private_key(Path(path).read_bytes(), None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError
        except (ValueError, OSError, TypeError):
            raise HTTPException(503, "Invalid signing key") from None
        with m.db.connect().execution_options(isolation_level="REPEATABLE READ") as c:
            result = audit_verify(c, org)
            if not result["intact"] or not result["checked"]:
                raise HTTPException(409, "Missing or inconsistent chain")
            if result["checked"] > 50000:
                raise HTTPException(413, "Audit snapshot exceeds export limit")
            rows = []
            size = 0
            q = """SELECT id,to_char(at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US') AS at,
                 actor,action,target,ip,status,request_id,org_id,category,resource,changes::text AS changes,
                 chain_seq,prev_hash,hash FROM audit_log WHERE org_id=%s ORDER BY chain_seq"""
            with c.exec_driver_sql(
                q, (org,), execution_options={"yield_per": 500}
            ) as stream:
                for item in stream.mappings():
                    row = dict(item)
                    size += len(canonical(row)) + 1
                    if size > LIMIT - 1024:
                        raise HTTPException(413, "Audit snapshot exceeds export limit")
                    rows.append(row)
        payload = dict(
            format="cybershield.audit.v1",
            org=org,
            created=datetime.now(timezone.utc).isoformat(),
            first=result["first_seq"],
            anchor=rows[0]["prev_hash"],
            head=result["head"],
            count=result["checked"],
            records=rows,
        )
        bundle = dict(payload=payload, signature=key.sign(canonical(payload)).hex())
        verify(bundle, key.public_key(), org)
        return Response(
            canonical(bundle),
            media_type="application/json",
            headers={
                "Content-Disposition": "attachment; filename=audit.json",
                "Cache-Control": "no-store",
            },
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--org", required=True, type=int)
    args = parser.parse_args()
    try:
        if args.bundle.stat().st_size > LIMIT:
            raise ValueError("Bundle too large")
        raw = args.bundle.read_bytes()
        bundle = json.loads(raw)
        if raw != canonical(bundle):
            raise ValueError("Noncanonical bundle")
        key = pem.load_pem_public_key(args.public_key.read_bytes())
        print(json.dumps(verify(bundle, key, args.org)))
    except InvalidSignature:
        raise SystemExit("Invalid signature") from None
    except (ValueError, KeyError, TypeError, OSError, RecursionError) as exc:
        raise SystemExit(f"Invalid audit bundle: {exc}") from None


if __name__ == "__main__":
    main()

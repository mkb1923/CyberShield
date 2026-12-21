"""Security data connectors (V10): file and webhook formats normalized to the
common event shape (occurred_at, src_ip, account, host, action, outcome,
attributes).

Connectors only parse data that an authorized source sends to CyberShield;
nothing here collects data from external infrastructure. Each connector has a
synthetic sample in ``samples/connectors`` that the tests parse.

Timestamp policy: for connector kinds (and for every kind when
``CS_STRICT_TIME=1``) events more than ``CS_MAX_SKEW_SECONDS`` (default 300)
in the future, or before 2000-01-01, are rejected as line errors. Old events
are accepted (late arrival) and land in their own time bucket.
"""

import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone

MAX_SKEW = timedelta(seconds=int(os.getenv("CS_MAX_SKEW_SECONDS", "300")))
EARLIEST = datetime(2000, 1, 1, tzinfo=timezone.utc)


# Built-in kinds keep their V9 behaviour (future timestamps accepted) unless
# CS_STRICT_TIME=1; connector kinds are always checked.
STRICT_TIME = os.getenv("CS_STRICT_TIME", "0") == "1"


class TimeRejected(ValueError):
    pass


def time_checked(kind):
    return STRICT_TIME or kind in CONNECTORS


def check_time(event, now=None):
    now = now or datetime.now(timezone.utc)
    t = event["occurred_at"]
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    if t > now + MAX_SKEW:
        raise TimeRejected(
            "Zaman damgası gelecekte: izin verilen saat kayması "
            f"{int(MAX_SKEW.total_seconds())} sn"
        )
    if t < EARLIEST:
        raise TimeRejected("Zaman damgası 2000-01-01 öncesinde")


def _event(dt, ip=None, account=None, host=None, action="", outcome="unknown", **attrs):
    return dict(
        dt=dt,
        ip=ip,
        account=account,
        host=host,
        action=action,
        outcome=outcome,
        attrs=attrs,
    )


def _iso(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


# --- Linux audit (auditd) ---------------------------------------------------
AUDIT = re.compile(r"type=(\S+) msg=audit\((\d+(?:\.\d+)?):\d+\): (.*)")


def auditd(line, zone, ref):
    kind, stamp, rest = AUDIT.fullmatch(line.strip()).groups()
    fields = dict(
        re.findall(
            r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)", rest.replace("msg='", "msg_='", 1)
        )
    )
    inner = fields.pop("msg_", "")
    fields.update(re.findall(r"(\w+)=(\"[^\"]*\"|\S+)", inner.strip("'")))
    fields = {k: v.strip("\"'") for k, v in fields.items()}
    res = fields.get("res", "")
    outcome = {"success": "success", "failed": "failure"}.get(res, "unknown")
    addr = fields.get("addr")
    action = {
        "USER_LOGIN": "login",
        "USER_AUTH": "login",
        "USER_ACCT": "account",
        "ADD_USER": "user_add",
        "ADD_GROUP": "group_add",
        "USER_ROLE_CHANGE": "role_change",
        "SERVICE_START": "service_start",
    }.get(kind, kind.lower())
    return _event(
        datetime.fromtimestamp(float(stamp), timezone.utc),
        ip=addr if addr and addr not in ("?", "-") else None,
        account=fields.get("acct") or fields.get("id"),
        host=fields.get("hostname")
        if fields.get("hostname") not in (None, "?")
        else None,
        action=action,
        outcome=outcome,
        audit_type=kind,
        exe=fields.get("exe"),
        terminal=fields.get("terminal"),
    )


# --- Firewall (iptables/UFW kernel log or key=value exports) -----------------
FW = re.compile(
    r"(\d{4}-\d\d-\d\dT\S+) (\S+) (?:kernel: )?(?:\[[\d. ]+\] )?\[?([A-Z ]+?)\]? ?(IN=.*)"
)


def firewall(line, zone, ref):
    stamp, host, verdict, rest = FW.fullmatch(line.strip()).groups()
    kv = dict(re.findall(r"(\w+)=(\S*)", rest))
    blocked = any(w in verdict for w in ("BLOCK", "DROP", "DENY", "REJECT"))
    return _event(
        _iso(stamp),
        ip=kv.get("SRC"),
        host=host,
        action="fw_" + ("deny" if blocked else "allow"),
        outcome="failure" if blocked else "success",
        dst=kv.get("DST"),
        proto=kv.get("PROTO"),
        dport=int(kv["DPT"]) if kv.get("DPT", "").isdigit() else None,
        verdict=verdict.strip(),
    )


# --- VPN (OpenVPN-style authentication lines) --------------------------------
VPN = re.compile(r"(\d{4}-\d\d-\d\dT\S+) (\S+) openvpn(?:\[\d+\])?: (.*)")


def vpn(line, zone, ref):
    stamp, host, msg = VPN.fullmatch(line.strip()).groups()
    peer = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]+):\d+", msg)
    user = re.search(r"(?:user|username|common name) '([^']+)'", msg, re.I)
    if re.search(
        r"auth(?:entication)? (?:failed|error)|AUTH_FAILED|TLS Auth Error", msg, re.I
    ):
        outcome = "failure"
    elif re.search(r"authenticated|Peer Connection Initiated|succeeded", msg, re.I):
        outcome = "success"
    else:
        outcome = "unknown"
    return _event(
        _iso(stamp),
        ip=peer.group(1) if peer else None,
        account=user.group(1) if user else None,
        host=host,
        action="vpn_login",
        outcome=outcome,
        message=msg[:500],
    )


# --- Cloud audit exports -----------------------------------------------------
def cloudtrail(line, zone, ref):
    """One AWS CloudTrail record per line (e.g. from ``jq -c '.Records[]'``)."""
    x = json.loads(line)
    ident = x.get("userIdentity") or {}
    login = (x.get("responseElements") or {}).get("ConsoleLogin")
    failed = bool(x.get("errorCode")) or login == "Failure"
    action = x["eventName"]
    if action == "ConsoleLogin":
        action = "login"
    return _event(
        _iso(x["eventTime"]),
        ip=x.get("sourceIPAddress")
        if re.fullmatch(r"[0-9a-fA-F.:]+", str(x.get("sourceIPAddress", "")))
        else None,
        account=ident.get("userName") or ident.get("arn") or ident.get("principalId"),
        host=x.get("eventSource"),
        action=action,
        outcome="failure" if failed else "success",
        region=x.get("awsRegion"),
        error=x.get("errorCode"),
        cloud="aws",
    )


def gcp_audit(line, zone, ref):
    """One Google Cloud audit log entry (LogEntry JSON) per line."""
    x = json.loads(line)
    p = x.get("protoPayload") or {}
    status = (p.get("status") or {}).get("code", 0)
    return _event(
        _iso(x["timestamp"]),
        ip=(p.get("requestMetadata") or {}).get("callerIp"),
        account=(p.get("authenticationInfo") or {}).get("principalEmail"),
        host=p.get("serviceName"),
        action=p.get("methodName") or "gcp_call",
        outcome="failure" if status else "success",
        resource=p.get("resourceName"),
        cloud="gcp",
    )


# --- Application authentication events (JSON) -------------------------------
def app_auth(line, zone, ref):
    """{"time","user","ip","result":"success|failure","app","method"}"""
    x = json.loads(line)
    result = str(x.get("result", x.get("outcome", ""))).lower()
    return _event(
        _iso(x.get("time") or x["timestamp"]),
        ip=x.get("ip"),
        account=x.get("user") or x.get("account"),
        host=x.get("app") or x.get("host"),
        action="login",
        outcome={
            "success": "success",
            "ok": "success",
            "failure": "failure",
            "failed": "failure",
            "denied": "failure",
        }.get(result, "unknown"),
        method=x.get("method"),
        mfa=x.get("mfa"),
    )


CONNECTORS = {
    "auditd": dict(
        parse=auditd,
        title="Linux audit (auditd)",
        format="type=… msg=audit(epoch:seq): key=value …",
        sample="auditd.log",
    ),
    "firewall": dict(
        parse=firewall,
        title="Güvenlik duvarı (iptables/UFW günlüğü)",
        format="ISO-zaman host kernel: [UFW BLOCK] IN=… SRC=… DST=… PROTO=… DPT=…",
        sample="firewall.log",
    ),
    "vpn": dict(
        parse=vpn,
        title="VPN kimlik doğrulama (OpenVPN)",
        format="ISO-zaman host openvpn[pid]: … user 'ad' … / AUTH_FAILED",
        sample="vpn.log",
    ),
    "cloudtrail": dict(
        parse=cloudtrail,
        title="AWS CloudTrail dışa aktarımı",
        format="Satır başına bir CloudTrail kaydı (JSON)",
        sample="cloudtrail.jsonl",
    ),
    "gcp_audit": dict(
        parse=gcp_audit,
        title="Google Cloud denetim günlüğü dışa aktarımı",
        format="Satır başına bir LogEntry (JSON)",
        sample="gcp_audit.jsonl",
    ),
    "app_auth": dict(
        parse=app_auth,
        title="Uygulama kimlik doğrulama olayları",
        format='{"time","user","ip","result","app","method"} (JSON satırları)',
        sample="app_auth.jsonl",
    ),
    "apache": dict(
        parse=None,  # combined log format, parsed like nginx
        title="Apache erişim günlüğü (combined)",
        format='ip - user [zaman] "istek" durum boyut …',
        sample="apache.log",
    ),
}
BUILTIN = {
    "linux": "Linux kimlik doğrulama (auth.log / secure)",
    "windows": "Windows güvenlik olayları (JSON dışa aktarımı)",
    "nginx": "Nginx erişim günlüğü",
    "json": "Genel JSON olayları",
    "syslog": "Syslog (RFC 5424 / 3164)",
    "csv": "CSV (başlık satırlı)",
}


def parse(kind, line, zone, ref):
    """Returns the normalized raw fields, or None if ``kind`` is built in."""
    spec = CONNECTORS.get(kind)
    if not spec or not spec["parse"]:
        return None
    return spec["parse"](line, zone, ref)


# --- Signed ingestion (replay protection) ----------------------------------
SIGNATURE_WINDOW = 300
REQUIRE_SIGNATURE = os.getenv("CS_REQUIRE_SIGNATURE", "0") == "1"


def signature(digest, stamp, body):
    """HMAC-SHA256 over "<unix seconds>." + body, keyed with the hex SHA-256 of
    the ingestion key (the server stores only that digest, never the key)."""
    return hmac.new(
        digest.encode(), str(stamp).encode() + b"." + body, hashlib.sha256
    ).hexdigest()


def verify_signature(req, body, cache, now=None):
    """Optional for key-authenticated requests; required for every key when
    CS_REQUIRE_SIGNATURE=1. A signed request must be fresh (±5 min) and each
    signature is accepted once, so a captured request cannot be replayed."""
    from fastapi import HTTPException

    digest = getattr(req.state, "key_digest", None)
    sent = req.headers.get("x-cs-signature")
    if digest is None or (not sent and not REQUIRE_SIGNATURE):
        return False
    stamp = req.headers.get("x-cs-timestamp", "")
    if not sent or not stamp.isdigit():
        raise HTTPException(401, "İmza ve zaman damgası gerekli")
    now = int(now if now is not None else time.time())
    if abs(now - int(stamp)) > SIGNATURE_WINDOW:
        raise HTTPException(401, "İmza zaman aşımına uğradı")
    if not hmac.compare_digest(sent.lower(), signature(digest, stamp, body)):
        raise HTTPException(401, "İmza geçersiz")
    try:
        fresh = cache.set("cs:sig:" + sent.lower(), 1, nx=True, ex=2 * SIGNATURE_WINDOW)
    except Exception:
        raise HTTPException(503, "İmza doğrulama deposu kullanılamıyor")
    if not fresh:
        raise HTTPException(409, "Bu istek daha önce alındı (yeniden oynatma)")
    return True


def register(m):
    import sqlalchemy as sa
    from fastapi import HTTPException
    from .schema_v3 import b, r

    @m.app.get("/api/connectors")
    def connectors():
        items = [
            dict(kind=k, title=v, builtin=True, format=None, sample=None)
            for k, v in BUILTIN.items()
        ] + [
            dict(
                kind=k,
                title=v["title"],
                builtin=False,
                format=v["format"],
                sample="samples/connectors/" + v["sample"],
            )
            for k, v in CONNECTORS.items()
        ]
        return dict(
            items=items,
            limits=dict(
                body_bytes=1048576,
                lines=5000,
                line_chars=65536,
                max_skew_seconds=int(MAX_SKEW.total_seconds()),
                earliest=EARLIEST.date().isoformat(),
            ),
            signature=dict(
                required=REQUIRE_SIGNATURE,
                window_seconds=SIGNATURE_WINDOW,
                headers=["X-CS-Timestamp", "X-CS-Signature"],
                scheme="hex(HMAC-SHA256(key=hex(SHA-256(ingestion key)), "
                "msg=timestamp + '.' + body))",
            ),
        )

    @m.app.get("/api/batches/{bid}/errors")
    def batch_errors(bid: str, limit: int = 200):
        limit = max(1, min(limit, 1000))
        with m.db.connect() as c:
            job = c.execute(
                sa.select(b.c.id, b.c.kind, b.c.state, b.c.total, b.c.errors).where(
                    b.c.id == bid
                )
            ).first()
            if not job:
                raise HTTPException(404, "Toplu iş bulunamadı")
            rows = c.execute(
                sa.select(r.c.line, r.c.error)
                .where(r.c.batch == bid, r.c.error.is_not(None))
                .order_by(r.c.line)
                .limit(limit)
            ).all()
            groups = c.execute(
                sa.select(r.c.error, sa.func.count())
                .where(r.c.batch == bid, r.c.error.is_not(None))
                .group_by(r.c.error)
            ).all()
        return dict(
            batch=job.id,
            kind=job.kind,
            state=job.state,
            total=job.total,
            errors=job.errors,
            by_reason={g[0]: g[1] for g in groups},
            # Line numbers and reasons only: the rejected raw content is not
            # echoed back, so the report can be shared without the payload.
            lines=[dict(line=x.line, error=x.error) for x in rows],
        )

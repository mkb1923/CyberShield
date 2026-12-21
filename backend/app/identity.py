"""Identity security: TOTP MFA, recovery codes, re-authentication, session
inventory and revocation, organization session policy (V10).

Design notes
------------
* Login with MFA is two-step. The password step returns a short-lived,
  single-purpose challenge (Redis, 5 minutes, 5 attempts); no session cookie
  exists until the second factor is verified.
* TOTP codes are accepted once: the last accepted time step is stored and an
  atomic conditional update rejects replays, also under concurrency.
* Recovery codes are 80-bit random values, shown once, stored as SHA-256.
* Sensitive operations require a recent authentication (``REAUTH_SECONDS``);
  a fresh login counts. The middleware enforces it (``needs_reauth``).
* When an organization requires MFA, members without an MFA-verified session
  are restricted to the enrollment endpoints (``restricted``).
* Wrong passwords or codes on authenticated endpoints answer 422, so the
  client does not mistake them for an expired session (401).
* Error messages never reveal whether an account exists or has MFA.
"""

import json
import re
import secrets
import sys
import time
from hashlib import sha256

import pyotp
import sqlalchemy as sa
from fastapi import HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from . import secretbox
from .schema_v9 import memberships as ms
from .schema_v10 import organizations as orgs
from .schema_v10 import recovery_codes as codes
from .schema_v10 import sessions, users
from .tenancy import ORG

REAUTH_SECONDS = 600
CHALLENGE_SECONDS = 300
CHALLENGE_TRIES = 5
ISSUER = "CyberShield"
GENERIC = "Kod geçersiz veya süresi doldu"

# Operations that need a recent password (and second factor, if enrolled).
REAUTH = [
    (m, re.compile(p))
    for m, p in [
        ("POST", r"/api/users"),
        ("PATCH", r"/api/users/[^/]+"),
        ("DELETE", r"/api/users/[^/]+/(mfa|sessions)"),
        ("PUT", r"/api/orgs/security"),
        ("POST", r"/api/orgs/sessions/revoke"),
        ("POST", r"/api/sessions/revoke-all"),
        ("POST", r"/api/orgs/\d+/members"),
        ("POST", r"/api/orgs"),
        ("POST", r"/api/keys"),
        ("DELETE", r"/api/keys/\d+"),
        ("POST", r"/api/sources/\d+/rotate"),
        ("POST", r"/api/notifications/channels"),
        ("PUT", r"/api/settings"),
        ("PUT", r"/api/response/settings"),
        ("POST", r"/api/mfa/recovery"),
        ("PUT", r"/api/governance"),
        ("DELETE", r"/api/evidence/\d+"),
    ]
]
# Paths a member may use while the organization's MFA requirement is unmet.
RESTRICTED_OK = {
    ("GET", "/api/me"),
    ("POST", "/api/logout"),
    ("POST", "/api/activity"),
    ("GET", "/api/mfa"),
    ("POST", "/api/mfa/setup"),
    ("POST", "/api/mfa/enable"),
    ("POST", "/api/reauth"),
    ("GET", "/api/orgs"),
    ("POST", "/api/orgs/switch"),
}


def now():
    # One clock for the whole API (tests move app.main.now).
    main = sys.modules.get("app.main")
    return main.now() if main else int(time.time())


def needs_reauth(method, path, session):
    if not any(m == method and rx.fullmatch(path) for m, rx in REAUTH):
        return False
    at = session.get("reauth_at")
    return not at or now() - at > REAUTH_SECONDS


def restricted(user, session):
    return bool(user.get("mfa_required")) and not (
        user.get("mfa_enabled") and session.get("mfa_at")
    )


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Code(Strict):
    code: str = Field(min_length=6, max_length=24)


class Challenge(Code):
    challenge: str = Field(min_length=20, max_length=64)


class Password(Strict):
    password: SecretStr = Field(min_length=1, max_length=128)


class PasswordCode(Password):
    code: str | None = Field(default=None, min_length=6, max_length=24)


class Policy(Strict):
    mfa_required: bool
    session_idle: int = Field(ge=300, le=86400)
    session_lifetime: int = Field(ge=900, le=7 * 86400)


def _recovery_hash(code):
    return sha256(re.sub(r"[^A-Z0-9]", "", code.upper()).encode()).hexdigest()


def new_recovery_codes(c, uid, n=10):
    c.execute(codes.delete().where(codes.c.user_id == uid))
    plain = []
    for _ in range(n):
        raw = secrets.token_hex(10).upper()  # 80 bits
        plain.append("-".join(raw[i : i + 5] for i in range(0, 20, 5)))
    c.execute(
        codes.insert(),
        [dict(user_id=uid, code_hash=_recovery_hash(p)) for p in plain],
    )
    return plain


def _totp_step(secret, code):
    """Return the matching time step (±1 step drift) or None."""
    if not re.fullmatch(r"\d{6}", code or ""):
        return None
    totp = pyotp.TOTP(secret)
    step = int(time.time()) // totp.interval
    for s in (step - 1, step, step + 1):
        if secrets.compare_digest(totp.generate_otp(s), code):
            return s
    return None


def verify_second_factor(c, user_row, code):
    """TOTP (single use) or an unused recovery code. Returns 'totp' | 'recovery' | None."""
    if not user_row.mfa_enabled or not user_row.mfa_secret or not code:
        return None
    step = _totp_step(secretbox.open_(user_row.mfa_secret), code.strip())
    if step is not None:
        # Atomic: concurrent replays of the same code cannot both succeed.
        used = c.execute(
            users.update()
            .where(
                users.c.id == user_row.id,
                sa.or_(users.c.mfa_last_step.is_(None), users.c.mfa_last_step < step),
            )
            .values(mfa_last_step=step)
        ).rowcount
        return "totp" if used else None
    if c.execute(
        codes.update()
        .where(
            codes.c.user_id == user_row.id,
            codes.c.code_hash == _recovery_hash(code),
            codes.c.used_at.is_(None),
        )
        .values(used_at=now())
    ).rowcount:
        return "recovery"
    return None


def policy_of(c, org):
    row = c.execute(
        sa.select(orgs.c.session_idle, orgs.c.session_lifetime).where(orgs.c.id == org)
    ).first()
    return (row.session_idle, row.session_lifetime) if row else (900, 28800)


def issue_session(m, c, r, response, row, org, mfa, sso=None):
    """Create a session row and cookie. Caller has verified every factor."""
    started = now()
    idle, lifetime = policy_of(c, org)
    sid = secrets.token_hex(16)
    if sso:
        role, expires = sso
        lifetime = min(lifetime, expires - started)
        if lifetime <= 0:
            raise HTTPException(401, GENERIC)
        sid = m.oidc.marker(row.id, role) + secrets.token_hex(10)[:19]
    elif not m.oidc.local_allowed(org):
        raise HTTPException(401, GENERIC)
    token = f"{started}.{secrets.token_urlsafe(32)}"
    c.execute(
        sessions.delete().where(
            sa.or_(sessions.c.expires <= started, sessions.c.digest == m.digest(r))
        )
    )
    c.execute(
        sessions.insert().values(
            digest=sha256(token.encode()).hexdigest(),
            user_id=row.id,
            expires=started + min(idle, lifetime),
            org_id=org,
            sid=sid,
            created=started,
            last_seen=started,
            deadline=started + lifetime,
            ip=r.state.ip[:64],
            agent=(r.headers.get("user-agent") or "")[:200],
            mfa_at=started if mfa else None,
            reauth_at=started,
        )
    )
    response.set_cookie(
        "sid",
        token,
        max_age=lifetime,
        httponly=True,
        secure=m.origin.startswith("https://"),
        samesite="strict",
    )
    flag_new_location(m, c, row, r.state.ip, org)


def flag_new_location(m, c, row, ip, org):
    """In-app notice when a known account signs in from an unseen address.

    Notifications are tenant rows (RLS, organization foreign key). Login runs
    before any organization is selected, so the notice is written explicitly
    for the session's organization and the context is restored afterwards
    (V13-05: without this a known user signing in from a new address got a
    500 on PostgreSQL and could not log in).
    """
    from .schema_v5 import notices
    from .schema_v9 import audit
    from .tenancy import current, use

    since = sa.func.now() - sa.text("interval '30 days'")
    if c.dialect.name != "postgresql":
        since = sa.literal("1970-01-01")
    seen = sa.select(audit.c.ip).where(
        audit.c.actor == row.name,
        audit.c.action.in_(["POST /api/login", "POST /api/login/mfa"]),
        audit.c.status == 200,
        audit.c.at >= since,
    )
    known = {x for (x,) in c.execute(seen.distinct().limit(50))}
    if known and ip not in known:
        use(c, org)
        try:
            c.execute(
                # org_id defaults to cs_org(), now the session's organization.
                notices.insert().values(
                    recipient=row.id,
                    message=f"Yeni bir adresten giriş yapıldı: {ip}. Siz değilseniz "
                    "oturumlarınızı kapatın ve parolanızı değiştirin.",
                )
            )
        finally:
            use(c, current())


def start_challenge(m, row):
    challenge = secrets.token_urlsafe(32)
    m.cache.set(f"mfa:{challenge}", row.id, ex=CHALLENGE_SECONDS)
    return challenge


def register(m):
    app = m.app

    def user_row(c, uid, lock=False):
        q = sa.select(users).where(users.c.id == uid)
        return c.execute(q.with_for_update() if lock else q).first()

    def check_password(row, password):
        try:
            m.ph.verify(row.password_hash, password.get_secret_value())
            return True
        except Exception:
            return False

    @app.post("/api/login/mfa")
    def login_mfa(data: Challenge, r: Request, response: Response):
        key = f"mfa:{data.challenge}"
        uid = m.cache.get(key)
        if not uid:
            raise HTTPException(401, GENERIC)
        uid = uid.decode()
        sso = None
        if uid.startswith("sso:"):
            uid, org, role, exp, mark = json.loads(uid[4:])
            if (
                not m.oidc.provider
                or m.oidc.provider.org != org
                or mark != m.oidc.marker(uid, role)
            ):
                raise HTTPException(401, GENERIC)
            sso = (role, exp)
        tries = m.cache.incr(key + ":n")
        m.cache.expire(key + ":n", CHALLENGE_SECONDS)
        if tries > CHALLENGE_TRIES or m.login_limited("mfa:" + uid):
            m.cache.delete(key)
            raise HTTPException(429, "İstek sınırı aşıldı")
        with m.db.begin() as c:
            row = user_row(c, uid, lock=True)
            if not row or not row.active:
                raise HTTPException(401, GENERIC)
            r.state.target = row.name
            factor = verify_second_factor(c, row, data.code)
            if not factor:
                raise HTTPException(401, GENERIC)
            member = c.execute(
                sa.select(ms.c.org_id, ms.c.role)
                .where(ms.c.user_id == row.id, ms.c.active)
                .where(ms.c.org_id == org if sso else sa.true())
                .order_by(ms.c.org_id)
                .limit(1)
            ).first()
            if not member or (sso and (row.platform_admin or member.role != role)):
                raise HTTPException(401, GENERIC)
            # The challenge may have expired or been consumed while waiting
            # on the user lock. Roll back factor use unless we own the claim.
            if m.cache.delete(key) != 1:
                raise HTTPException(401, GENERIC)
            ORG.set(member.org_id)
            r.state.actor = row.name
            r.state.category = "security"
            issue_session(m, c, r, response, row, member.org_id, mfa=True, sso=sso)
            if factor == "recovery":
                r.state.summary = "Kurtarma koduyla giriş"
            m.record(c, r, 200)
        r.state.logged = True
        return dict(
            id=row.id,
            name=row.name,
            role=member.role,
            active=row.active,
            org=member.org_id,
        )

    @app.get("/api/mfa")
    def mfa_status(r: Request):
        uid = r.state.user["id"]
        with m.db.connect() as c:
            row = user_row(c, uid)
            left = c.scalar(
                sa.select(sa.func.count()).where(
                    codes.c.user_id == uid, codes.c.used_at.is_(None)
                )
            )
        return dict(
            enabled=bool(row.mfa_enabled),
            enrolled_at=row.mfa_enrolled_at,
            recovery_remaining=left if row.mfa_enabled else 0,
            required=bool(r.state.user.get("mfa_required")),
            session_verified=bool(r.state.session.get("mfa_at")),
            available=secretbox.available(),
        )

    @app.post("/api/mfa/setup")
    def mfa_setup(data: Password, r: Request):
        uid = r.state.user["id"]
        r.state.category = "security"
        with m.db.begin() as c:
            row = user_row(c, uid, lock=True)
            if not check_password(row, data.password):
                raise HTTPException(422, "Parola hatalı")
            if row.mfa_enabled:
                raise HTTPException(409, "MFA zaten etkin")
            secret = pyotp.random_base32()
            c.execute(
                users.update()
                .where(users.c.id == uid)
                .values(mfa_pending=secretbox.seal(secret))
            )
        uri = pyotp.TOTP(secret).provisioning_uri(name=row.name, issuer_name=ISSUER)
        return dict(secret=secret, uri=uri)

    @app.post("/api/mfa/enable")
    def mfa_enable(data: Code, r: Request):
        uid = r.state.user["id"]
        r.state.category = "security"
        with m.db.begin() as c:
            row = user_row(c, uid, lock=True)
            if row.mfa_enabled or not row.mfa_pending:
                raise HTTPException(409, "Önce MFA kurulumunu başlatın")
            secret = secretbox.open_(row.mfa_pending)
            step = _totp_step(secret, data.code.strip())
            if step is None:
                raise HTTPException(422, GENERIC)
            c.execute(
                users.update()
                .where(users.c.id == uid)
                .values(
                    mfa_enabled=True,
                    mfa_secret=row.mfa_pending,
                    mfa_pending=None,
                    mfa_last_step=step,
                    mfa_enrolled_at=now(),
                )
            )
            plain = new_recovery_codes(c, uid)
            c.execute(
                sessions.update()
                .where(sessions.c.digest == m.digest(r))
                .values(mfa_at=now(), reauth_at=now())
            )
            r.state.summary = "MFA etkinleştirildi"
        return dict(recovery_codes=plain)

    @app.post("/api/mfa/disable")
    def mfa_disable(data: PasswordCode, r: Request):
        uid = r.state.user["id"]
        r.state.category = "security"
        with m.db.begin() as c:
            row = user_row(c, uid, lock=True)
            if not row.mfa_enabled:
                raise HTTPException(409, "MFA etkin değil")
            if not check_password(row, data.password) or not verify_second_factor(
                c, row, data.code
            ):
                raise HTTPException(422, "Parola veya kod hatalı")
            if any_required(c, uid):
                raise HTTPException(
                    409, "Üyesi olduğunuz bir kurum MFA zorunlu kılıyor"
                )
            c.execute(
                users.update()
                .where(users.c.id == uid)
                .values(mfa_enabled=False, mfa_secret=None, mfa_last_step=None)
            )
            c.execute(codes.delete().where(codes.c.user_id == uid))
            c.execute(
                sessions.delete().where(
                    sessions.c.user_id == uid, sessions.c.digest != m.digest(r)
                )
            )
            r.state.summary = "MFA kapatıldı"
        return {"ok": True}

    @app.post("/api/mfa/recovery")
    def mfa_recovery(r: Request):
        uid = r.state.user["id"]
        r.state.category = "security"
        with m.db.begin() as c:
            row = user_row(c, uid, lock=True)
            if not row.mfa_enabled:
                raise HTTPException(409, "MFA etkin değil")
            r.state.summary = "Kurtarma kodları yenilendi"
            return dict(recovery_codes=new_recovery_codes(c, uid))

    def any_required(c, uid):
        return bool(
            c.scalar(
                sa.select(sa.func.count())
                .select_from(ms.join(orgs, orgs.c.id == ms.c.org_id))
                .where(ms.c.user_id == uid, ms.c.active, orgs.c.mfa_required)
            )
        )

    @app.post("/api/reauth")
    def reauth(data: PasswordCode, r: Request):
        if (r.state.session["sid"] or "").startswith("s"):
            raise HTTPException(403, "OIDC", headers={"X-CS-Reauth": "oidc"})
        uid = r.state.user["id"]
        r.state.category = "security"
        if m.login_limited("reauth:" + uid):
            raise HTTPException(429, "İstek sınırı aşıldı")
        with m.db.begin() as c:
            row = user_row(c, uid, lock=True)
            ok = check_password(row, data.password)
            factor = None
            if ok and row.mfa_enabled:
                factor = verify_second_factor(c, row, data.code)
                ok = bool(factor)
            if not ok:
                raise HTTPException(422, "Parola veya kod hatalı")
            values = dict(reauth_at=now())
            if factor:
                values["mfa_at"] = now()
            c.execute(
                sessions.update()
                .where(sessions.c.digest == m.digest(r))
                .values(**values)
            )
        return dict(valid_for=REAUTH_SECONDS)

    def session_view(x, current):
        return dict(
            id=x.sid,
            created=x.created,
            last_seen=x.last_seen,
            expires=x.expires,
            ip=x.ip,
            agent=(x.agent or "")[:120],
            mfa=bool(x.mfa_at),
            org=x.org_id,
            current=x.digest == current,
        )

    @app.get("/api/sessions")
    def my_sessions(r: Request):
        with m.db.connect() as c:
            rows = c.execute(
                sa.select(sessions)
                .where(sessions.c.user_id == r.state.user["id"])
                .where(sessions.c.expires > now())
                .order_by(sessions.c.created.desc())
            ).all()
        return [session_view(x, m.digest(r)) for x in rows]

    @app.delete("/api/sessions/{sid}")
    def end_session(sid: str, r: Request):
        r.state.category = "security"
        r.state.target = "session"
        with m.db.begin() as c:
            if not c.execute(
                sessions.delete().where(
                    sessions.c.sid == sid, sessions.c.user_id == r.state.user["id"]
                )
            ).rowcount:
                raise HTTPException(404, "Oturum bulunamadı")
        return {"ok": True}

    @app.post("/api/sessions/revoke-others")
    def end_others(r: Request):
        r.state.category = "security"
        with m.db.begin() as c:
            n = c.execute(
                sessions.delete().where(
                    sessions.c.user_id == r.state.user["id"],
                    sessions.c.digest != m.digest(r),
                )
            ).rowcount
        return dict(revoked=n)

    @app.post("/api/sessions/revoke-all")
    def end_everyone(r: Request):
        """Platform administrators only: every session except the caller's."""
        if not r.state.user.get("platform_admin"):
            raise HTTPException(403, "Erişim reddedildi")
        r.state.category = "security"
        with m.db.begin() as c:
            n = c.execute(
                sessions.delete().where(sessions.c.digest != m.digest(r))
            ).rowcount
            r.state.summary = f"Tüm oturumlar kapatıldı ({n})"
        return dict(revoked=n)

    def member_or_404(c, uid):
        if not c.scalar(
            sa.select(ms.c.user_id).where(ms.c.user_id == uid, ms.c.org_id == ORG.get())
        ):
            raise HTTPException(404, "Kullanıcı bulunamadı")

    @app.get("/api/users/{uid}/sessions")
    def member_sessions(uid: str, r: Request):
        with m.db.connect() as c:
            member_or_404(c, uid)
            rows = c.execute(
                sa.select(sessions).where(
                    sessions.c.user_id == uid,
                    sessions.c.org_id == ORG.get(),
                    sessions.c.expires > now(),
                )
            ).all()
        return [session_view(x, m.digest(r)) for x in rows]

    @app.delete("/api/users/{uid}/sessions")
    def end_member_sessions(uid: str, r: Request):
        """Revoke a member's sessions that act in this organization."""
        r.state.category = "security"
        r.state.target = uid
        with m.db.begin() as c:
            member_or_404(c, uid)
            n = c.execute(
                sessions.delete().where(
                    sessions.c.user_id == uid,
                    sessions.c.org_id == ORG.get(),
                    sessions.c.digest != m.digest(r),
                )
            ).rowcount
        return dict(revoked=n)

    @app.delete("/api/users/{uid}/mfa")
    def reset_member_mfa(uid: str, r: Request):
        """Account recovery by an administrator: removes the member's MFA and
        ends all of their sessions. The member must enroll again."""
        if uid == r.state.user["id"]:
            raise HTTPException(409, "Kendi MFA'nızı buradan sıfırlayamazsınız")
        r.state.category = "security"
        r.state.target = uid
        r.state.summary = "Üyenin MFA kaydı sıfırlandı"
        with m.db.begin() as c:
            member_or_404(c, uid)
            # Only the organization's own admins, and never a platform admin's
            # account from a regular organization admin.
            target = user_row(c, uid, lock=True)
            if target.platform_admin and not r.state.user.get("platform_admin"):
                raise HTTPException(403, "Erişim reddedildi")
            c.execute(
                users.update()
                .where(users.c.id == uid)
                .values(
                    mfa_enabled=False,
                    mfa_secret=None,
                    mfa_pending=None,
                    mfa_last_step=None,
                )
            )
            c.execute(codes.delete().where(codes.c.user_id == uid))
            c.execute(sessions.delete().where(sessions.c.user_id == uid))
        return {"ok": True}

    @app.get("/api/orgs/security")
    def get_policy():
        with m.db.connect() as c:
            row = c.execute(
                sa.select(
                    orgs.c.mfa_required, orgs.c.session_idle, orgs.c.session_lifetime
                ).where(orgs.c.id == ORG.get())
            ).first()
            total, enrolled = c.execute(
                sa.select(
                    sa.func.count(),
                    sa.func.count().filter(users.c.mfa_enabled),
                )
                .select_from(ms.join(users, users.c.id == ms.c.user_id))
                .where(ms.c.org_id == ORG.get(), ms.c.active)
            ).first()
        return dict(row._mapping, members=total, mfa_enrolled=enrolled)

    @app.put("/api/orgs/security")
    def set_policy(data: Policy, r: Request):
        r.state.category = "security"
        r.state.resource = f"org:{ORG.get()}"
        if data.mfa_required and not r.state.user.get("mfa_enabled"):
            raise HTTPException(
                409, "MFA zorunluluğu için önce kendi MFA'nızı etkinleştirin"
            )
        with m.db.begin() as c:
            before = c.execute(
                sa.select(
                    orgs.c.mfa_required, orgs.c.session_idle, orgs.c.session_lifetime
                ).where(orgs.c.id == ORG.get())
            ).first()
            c.execute(
                orgs.update().where(orgs.c.id == ORG.get()).values(**data.model_dump())
            )
        r.state.changes = dict(before=dict(before._mapping), after=data.model_dump())
        return data.model_dump()

    @app.post("/api/orgs/sessions/revoke")
    def end_org_sessions(r: Request):
        r.state.category = "security"
        with m.db.begin() as c:
            n = c.execute(
                sessions.delete().where(
                    sessions.c.org_id == ORG.get(), sessions.c.digest != m.digest(r)
                )
            ).rowcount
        r.state.summary = f"Kurumdaki oturumlar kapatıldı ({n})"
        return dict(revoked=n)

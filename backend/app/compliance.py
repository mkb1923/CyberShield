"""Control mapping overview (ISO/IEC 27001:2022 Annex A, NIST CSF 2.0, CIS v8).

This is a self-assessment aid that shows which platform capabilities support
which controls and where gaps remain. It is not a certification, an audit
opinion or a statement of compliance.
"""

from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

from .schema_v3 import e
from .schema_v9 import audit, detection_rules, log_sources, settings
from .tenancy import ORG

DISCLAIMER = (
    "Öz değerlendirme eşlemesidir; sertifika, denetim görüşü veya uyum beyanı değildir."
)

# status: implemented | partial | missing  (capability of the platform itself)
CONTROLS = [
    dict(
        id="logging",
        title="Olay kaydı ve izleme",
        iso=["A.8.15", "A.8.16"],
        nist=["DE.CM-01", "DE.CM-09"],
        cis=["8.2", "8.11"],
        status="implemented",
        note="Linux, Windows, nginx, syslog, CSV, JSON ve webhook alımı; normalizasyon, kaynak sağlığı.",
    ),
    dict(
        id="audit",
        title="Yönetici işlemlerinin denetim kaydı",
        iso=["A.8.15", "A.5.28"],
        nist=["PR.PS-04"],
        cis=["8.5"],
        status="implemented",
        privacy=["GDPR Art. 30"],
        note="Uygulama rolü için ekleme-yalnız; önce/sonra kayıtları maskelenir; kurum başına SHA-256 hash zinciri, günlük zamanlanmış doğrulama ve geçmişi. Dış WORM depolama yok.",
    ),
    dict(
        id="access",
        title="Rol tabanlı erişim ve kurum yalıtımı",
        iso=["A.5.15", "A.8.2", "A.8.3"],
        nist=["PR.AA-05"],
        cis=["6.8"],
        status="partial",
        privacy=["KVKK m.12", "GDPR Art. 32"],
        note="Viewer/Analyst/Admin rolleri, PostgreSQL RLS, TOTP MFA ve kurum MFA zorunluluğu, oturum yönetimi, hassas işlemlerde yeniden doğrulama. SSO/OIDC yok.",
    ),
    dict(
        id="detection",
        title="Tespit ve anomali analizi",
        iso=["A.8.16"],
        nist=["DE.AE-02", "DE.AE-03"],
        cis=["13.1"],
        status="implemented",
        note="İmza, istatistiksel ve korelasyon kuralları; sürümlü özel kurallar.",
    ),
    dict(
        id="incident",
        title="Olay müdahale süreci",
        iso=["A.5.24", "A.5.25", "A.5.26"],
        nist=["RS.MA-01", "RS.AN-03"],
        cis=["17.4"],
        status="implemented",
        note="Vaka çalışma alanı, SLA, yükseltme, playbook ve onaylı yanıt eylemleri.",
    ),
    dict(
        id="evidence",
        title="Kanıt toplama",
        iso=["A.5.28"],
        nist=["RS.AN-06"],
        cis=["17.8"],
        status="partial",
        privacy=["KVKK m.12"],
        note="Kanıt dosyaları SHA-256 ile saklanır, indirmede doğrulanır, erişim geçmişi ve manifest tutulur. Dış zaman damgası veya imza yok.",
    ),
    dict(
        id="backup",
        title="Yedekleme ve geri yükleme",
        iso=["A.8.13"],
        nist=["PR.DS-11"],
        cis=["11.2", "11.5"],
        status="partial",
        note="scripts/backup.sh yedek alır ve geçici veritabanında geri yüklemeyi doğrular; zamanlama operatöre aittir.",
    ),
    dict(
        id="retention",
        title="Saklama süreleri",
        iso=["A.5.33"],
        nist=["PR.DS-01"],
        cis=["3.4"],
        status="implemented",
        privacy=["KVKK m.7", "GDPR Art. 5(1)(e)"],
        note="Kurum bazında log saklama; denetim kaydı saklaması sahip rolüyle çalışan bakım komutuyla.",
    ),
    dict(
        id="vuln",
        title="Zafiyet yönetimi",
        iso=["A.8.8"],
        nist=["ID.RA-01"],
        cis=["7.1"],
        status="missing",
        note="Platform zafiyet taraması yapmaz; yalnız bağımlılık denetimi (pip-audit, npm audit) CI'da çalışır.",
    ),
]


def overview(c):
    now = datetime.now(timezone.utc)
    day = now - timedelta(days=1)
    evidence = dict(
        events_24h=c.scalar(
            sa.select(sa.func.count()).select_from(e).where(e.c.occurred_at >= day)
        )
        or 0,
        sources=c.scalar(sa.select(sa.func.count()).select_from(log_sources)) or 0,
        custom_rules=c.scalar(
            sa.select(sa.func.count())
            .select_from(detection_rules)
            .where(detection_rules.c.current, detection_rules.c.enabled)
        )
        or 0,
        audit_records_30d=c.scalar(
            sa.select(sa.func.count())
            .select_from(audit)
            # audit_log has no row level security: filter explicitly.
            .where(audit.c.org_id == ORG.get(), audit.c.at >= now - timedelta(days=30))
        )
        or 0,
        retention_days=c.scalar(sa.select(settings.c.retention_days)),
        audit_days=c.scalar(sa.select(settings.c.audit_days)),
    )
    counts = {
        s: sum(1 for x in CONTROLS if x["status"] == s)
        for s in ("implemented", "partial", "missing")
    }
    return dict(
        disclaimer=DISCLAIMER, summary=counts, evidence=evidence, controls=CONTROLS
    )


def register(m):
    @m.app.get("/api/compliance")
    def compliance():
        with m.db.connect() as c:
            return overview(c)

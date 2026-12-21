"""Static detection catalogue: titles, categories, MITRE ATT&CK mapping and
defensive recommendations for every rule CyberShield can raise.

The mapping is curated by hand and is a heuristic classification. It is not
threat intelligence and is labelled as such in the API.
"""

import math

SEVERITIES = ["Düşük", "Orta", "Yüksek", "Kritik"]
TERMINAL = ("resolved", "closed")
STATES = ("open", "investigating", "contained", "resolved", "closed")
# Allowed lifecycle transitions. Reopening a resolved or closed incident is
# an explicit transition back to "investigating".
TRANSITIONS = {
    "open": {"investigating", "contained", "resolved", "closed"},
    "investigating": {"open", "contained", "resolved", "closed"},
    "contained": {"investigating", "resolved", "closed"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"},
}


def severity(score):
    return SEVERITIES[min(3, max(0, int(score)) // 25)]


def rank(label):
    return SEVERITIES.index(label) if label in SEVERITIES else 0


def T(tid, name, tactic):
    return dict(id=tid, name=name, tactic=tactic)


RULES = {
    "auth_pressure": dict(
        title="Uzun süreli kimlik doğrulama etkinliği",
        category="credential_access",
        mitre=[T("T1110", "Brute Force", "Credential Access")],
        confidence=(60, 5, 85),
        actions=["Kaynakları, hizmet hesaplarını ve başarılı girişleri doğrulayın."],
    ),
    "brute_force": dict(
        title="Kaba kuvvet",
        category="credential_access",
        mitre=[T("T1110.001", "Brute Force: Password Guessing", "Credential Access")],
        confidence=(65, 8, 95),
        actions=[
            "Kaynak IP adresinin diğer hesaplara erişimini inceleyin",
            "Hedef hesapta çok faktörlü kimlik doğrulamayı zorunlu kılın",
            "Onaylı politika ile kaynağa geçici erişim kısıtlaması değerlendirin",
        ],
    ),
    "password_spraying": dict(
        title="Parola püskürtme",
        category="credential_access",
        mitre=[T("T1110.003", "Brute Force: Password Spraying", "Credential Access")],
        confidence=(70, 8, 95),
        actions=[
            "Hedeflenen hesapların son başarılı girişlerini kontrol edin",
            "Zayıf veya ortak parolaları sıfırlatın",
            "Kaynak IP için erişim kısıtlaması önerisini inceleyin",
        ],
    ),
    "success_after_failures": dict(
        title="Başarısız denemelerden sonra başarılı giriş",
        category="initial_access",
        mitre=[
            T("T1110", "Brute Force", "Credential Access"),
            T("T1078", "Valid Accounts", "Initial Access"),
        ],
        confidence=(80, 5, 97),
        actions=[
            "Hesap sahibine girişi doğrulatın ve parolayı sıfırlayın",
            "Hesabın etkin oturumlarını sonlandırın",
            "Girişten sonraki işlemleri zaman çizelgesinde inceleyin",
        ],
    ),
    "credential_stuffing": dict(
        title="Kimlik bilgisi doldurma",
        category="credential_access",
        mitre=[T("T1110.004", "Brute Force: Credential Stuffing", "Credential Access")],
        confidence=(70, 6, 95),
        actions=[
            "Sızmış parola listelerine karşı hesapları kontrol edin",
            "Giriş uç noktasına CAPTCHA veya ek doğrulama ekleyin",
            "Dağıtık kaynak IP adreslerini izleme listesine alın",
        ],
    ),
    "new_source_login": dict(
        title="Hesap için yeni kaynaktan başarılı giriş",
        category="suspicious_authentication",
        mitre=[T("T1078", "Valid Accounts", "Initial Access")],
        confidence=(45, 5, 70),
        actions=[
            "Hesap sahibiyle yeni konumu veya cihazı doğrulayın",
            "Hesap için çok faktörlü kimlik doğrulamayı denetleyin",
        ],
    ),
    "sql_injection": dict(
        title="SQL enjeksiyonu denemesi",
        category="web_attack",
        mitre=[T("T1190", "Exploit Public-Facing Application", "Initial Access")],
        confidence=(0, 0, 95),
        actions=[
            "Hedef uç noktada parametrik sorgu kullanımını doğrulayın",
            "Uygulama ve veritabanı hata loglarını aynı zaman aralığında inceleyin",
            "WAF kurallarını bu kalıp için gözden geçirin",
        ],
    ),
    "xss": dict(
        title="Siteler arası betik (XSS) denemesi",
        category="web_attack",
        mitre=[
            T("T1189", "Drive-by Compromise", "Initial Access"),
            T(
                "T1059.007",
                "Command and Scripting Interpreter: JavaScript",
                "Execution",
            ),
        ],
        confidence=(0, 0, 95),
        actions=[
            "Yanıtta çıktı kodlamasını ve Content-Security-Policy başlığını doğrulayın",
            "Saklanan içerikte aynı yükün bulunup bulunmadığını kontrol edin",
        ],
    ),
    "path_traversal": dict(
        title="Dizin geçişi denemesi",
        category="web_attack",
        mitre=[
            T("T1190", "Exploit Public-Facing Application", "Initial Access"),
            T("T1083", "File and Directory Discovery", "Discovery"),
        ],
        confidence=(0, 0, 95),
        actions=[
            "Dosya yolu parametrelerinin kanonik hale getirildiğini doğrulayın",
            "Başarılı (2xx) yanıtlar için sunucu dosya erişimini inceleyin",
        ],
    ),
    "request_flood": dict(
        title="Anormal istek sıklığı",
        category="availability",
        mitre=[T("T1499", "Endpoint Denial of Service", "Impact")],
        confidence=(60, 8, 92),
        actions=[
            "Kaynağın meşru bir izleyici veya entegrasyon olup olmadığını doğrulayın",
            "Ters vekilde hız sınırını değerlendirin",
        ],
    ),
    "unauthorized_access": dict(
        title="Yetkisiz erişim denemeleri",
        category="unauthorized_access",
        mitre=[T("T1078", "Valid Accounts", "Initial Access")],
        confidence=(60, 8, 92),
        actions=[
            "Reddedilen kaynakları ve kullanılan kimlik bilgilerini inceleyin",
            "Aynı IP için başarılı yanıtları zaman çizelgesinde kontrol edin",
        ],
    ),
    "sensitive_path_probe": dict(
        title="Hassas yol taraması",
        category="reconnaissance",
        mitre=[T("T1595.003", "Active Scanning: Wordlist Scanning", "Reconnaissance")],
        confidence=(65, 8, 92),
        actions=[
            "Taranan yolların sunucuda bulunmadığını doğrulayın",
            "Kaynağı izleme listesine alın",
        ],
    ),
    "ioc_match": dict(
        title="Tehdit göstergesi eşleşmesi",
        category="threat_intel",
        mitre=[],
        confidence=(0, 0, 98),
        actions=[
            "Göstergenin kaynağını ve geçerlilik süresini doğrulayın",
            "Aynı göstergeyle eşleşen diğer olayları inceleyin",
        ],
    ),
    "unusual_login_time": dict(
        title="Olağandışı saatte başarılı giriş",
        category="anomaly",
        mitre=[T("T1078", "Valid Accounts", "Initial Access")],
        confidence=(45, 0, 70),
        actions=[
            "Hesap sahibine girişin kendisine ait olup olmadığını sorun",
            "Aynı oturumdaki sonraki etkinliği inceleyin",
        ],
    ),
    "account_volume": dict(
        title="Olağandışı hesap etkinliği",
        category="anomaly",
        mitre=[T("T1078", "Valid Accounts", "Defense Evasion")],
        confidence=(45, 6, 75),
        actions=[
            "Hesabın bu saatteki olay türlerini inceleyin",
            "Otomasyon veya toplu iş olup olmadığını doğrulayın",
        ],
    ),
    "privilege_change": dict(
        title="Şüpheli yetki değişikliği",
        category="privilege",
        mitre=[T("T1098", "Account Manipulation", "Persistence")],
        confidence=(70, 0, 85),
        actions=[
            "Değişikliğin onaylı bir talebe dayandığını doğrulayın",
            "Eklenen hesabın grup üyeliklerini ve son girişlerini inceleyin",
        ],
    ),
    "admin_tampering": dict(
        title="Şüpheli yönetim işlemi (denetim/iz silme)",
        category="defense_evasion",
        mitre=[
            T("T1070", "Indicator Removal", "Defense Evasion"),
            T(
                "T1562.002",
                "Impair Defenses: Disable Windows Event Logging",
                "Defense Evasion",
            ),
        ],
        confidence=(85, 0, 95),
        actions=[
            "Sunucuyu yalıtmayı değerlendirin ve yedek loglarla zaman çizelgesi oluşturun",
            "İşlemi yapan hesabın oturumlarını sonlandırın",
        ],
    ),
    "service_install": dict(
        title="Yeni servis kurulumu",
        category="persistence",
        mitre=[
            T(
                "T1543.003",
                "Create or Modify System Process: Windows Service",
                "Persistence",
            )
        ],
        confidence=(60, 0, 80),
        actions=[
            "Servisin ikili dosyasını ve imzasını doğrulayın",
            "Değişiklik kaydıyla karşılaştırın",
        ],
    ),
    "asset_multi_threat": dict(
        title="Aynı varlıkta birden çok tehdit",
        category="correlation",
        mitre=[],
        confidence=(70, 5, 92),
        actions=[
            "Varlığın tüm açık vakalarını tek inceleme altında birleştirmeyi değerlendirin",
            "Varlığı önceliklendirin",
        ],
    ),
    "corr_multi_stage_auth": dict(
        title="Çok aşamalı şüpheli kimlik doğrulama",
        category="correlation",
        mitre=[
            T("T1110", "Brute Force", "Credential Access"),
            T("T1078", "Valid Accounts", "Initial Access"),
        ],
        confidence=(70, 5, 95),
        actions=[
            "Zincirdeki alarmları sırasıyla inceleyin (kanıt listesi)",
            "Hesabın oturumlarını sonlandırmayı ve parolasını sıfırlamayı değerlendirin",
        ],
    ),
    "corr_multi_account_source": dict(
        title="Tek kaynaktan çok sayıda hesap",
        category="correlation",
        mitre=[T("T1110.003", "Brute Force: Password Spraying", "Credential Access")],
        confidence=(60, 5, 92),
        actions=["Etkilenen hesapların başarılı girişlerini kontrol edin"],
    ),
    "corr_account_risk_escalation": dict(
        title="Hesap riskinde yükselme",
        category="correlation",
        mitre=[],
        confidence=(60, 5, 90),
        actions=["Hesabın açık vakalarını tek inceleme altında toplayın"],
    ),
    "corr_admin_activity": dict(
        title="Olağandışı yönetimsel etkinlik",
        category="correlation",
        mitre=[T("T1098", "Account Manipulation", "Persistence")],
        confidence=(60, 5, 90),
        actions=["Değişikliklerin onaylı taleplere dayandığını doğrulayın"],
    ),
    "corr_recurring_activity": dict(
        title="Uzun dönemde tekrarlayan şüpheli etkinlik",
        category="correlation",
        mitre=[],
        confidence=(50, 5, 85),
        actions=["Önceki vakaların kapanış nedenlerini gözden geçirin"],
    ),
    "corr_cross_source": dict(
        title="Birden çok kaynakta ilişkili alarmlar",
        category="correlation",
        mitre=[],
        confidence=(55, 5, 90),
        actions=["Kaynaklar arası zaman çizelgesini birlikte inceleyin"],
    ),
    "corr_baseline_shift": dict(
        title="Hesap davranış taban çizgisinde değişim",
        category="anomaly",
        mitre=[T("T1078", "Valid Accounts", "Defense Evasion")],
        confidence=(45, 5, 75),
        actions=[
            "Hacim artışının planlı bir işten kaynaklanıp kaynaklanmadığını doğrulayın"
        ],
    ),
    "behavioral_anomaly": dict(
        title="Davranışsal anomali",
        category="anomaly",
        mitre=[],
        confidence=(50, 5, 75),
        actions=[
            "Kaynağın olağan çalışma saatleri ve hacmiyle karşılaştırın",
            "Aynı saatteki diğer olaylarla ilişkilendirin",
        ],
    ),
    "manual_report": dict(
        title="Analist bildirimi",
        category="manual",
        mitre=[],
        confidence=(100, 0, 100),
        actions=["Vaka notlarındaki inceleme adımlarını izleyin"],
    ),
}


def confidence(rule, observed=None, threshold=None, base=None):
    """Confidence rises logarithmically with how far the threshold was exceeded."""
    start, step, cap = RULES.get(rule, dict(confidence=(50, 0, 90)))["confidence"]
    if base is not None:
        start = base
    if observed and threshold:
        start += step * math.log2(max(1.0, observed / threshold))
    return int(min(cap, max(0, round(start))))


def describe(rule):
    meta = RULES.get(rule) or dict(
        title=rule, category="other", mitre=[], actions=[], confidence=(50, 0, 90)
    )
    return dict(
        title=meta["title"],
        category=meta["category"],
        mitre=meta["mitre"],
        recommendations=meta["actions"],
        mapping="heuristic",
    )

# CyberShield

CyberShield, kendi sunucunuzda çalışan, çok kurumlu (multi-tenant) bir güvenlik izleme ve olay müdahale platformudur. Linux auth, syslog, web erişim, JSON, CSV, webhook ve Windows Security loglarını alır. Bu loglarda kimlik doğrulama saldırılarını, web saldırı imzalarını ve davranış sapmalarını tespit eder. Alarmları açıklanabilir bir risk puanıyla vakalara bağlar ve analistlerin vakaları yaşam döngüsü boyunca yönetmesini sağlar.

> **Durum:** Sürüm 10.0.0, sürüm adayı denetiminden önceki son özellik aşamasıdır. Otomatik testler (PostgreSQL satır düzeyi güvenlik ve çok worker testleri dahil) ve PostgreSQL 16 üzerinde 010→014 geçişleri başarılıdır; bu ortamda tam Compose yığını (Prometheus/Grafana profili dahil) temiz kurulumla doğrulandı; ayrıntılar `DEVELOPMENT_PROGRESS.md` dosyasındadır. Ölçülmüş performans değerleri [docs/PERFORMANCE.md](docs/PERFORMANCE.md) dosyasındadır. Bağımsız güvenlik denetimi ve gerçek üretim trafiğiyle doğrulama yapılmamıştır; platform üretime hazır olarak sunulmaz. Üretim kullanımı öncesinde [Bilinen sınırlamalar](#bilinen-sınırlamalar) ve [Üretim için öneriler](#üretim-için-öneriler) bölümlerini okuyun.

## İçindekiler

- [Özellikler](#özellikler)
- [Mimari](#mimari)
- [Kurulum](#kurulum)
- [Yapılandırma](#yapılandırma)
- [Roller ve yetkiler](#roller-ve-yetkiler)
- [Güvenlik modeli](#güvenlik-modeli)
- [Testler](#testler)
- [Yedekleme ve geri yükleme](#yedekleme-ve-geri-yükleme)
- [Yükseltme](#yükseltme)
- [Sorun giderme](#sorun-giderme)
- [Bilinen sınırlamalar](#bilinen-sınırlamalar)
- [Üretim için öneriler](#üretim-için-öneriler)
- [Yol haritası](#yol-haritası)

Ayrıntılı belgeler `docs/` altındadır:

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): bileşenler, veri akışı ve şema.
- [docs/DETECTIONS.md](docs/DETECTIONS.md): kurallar, eşikler, güven ve risk hesaplaması, MITRE eşlemesi.
- [docs/API.md](docs/API.md): uç noktalar ve gereken roller.
- [docs/OPERATIONS.md](docs/OPERATIONS.md): işletim, izleme, yedekleme, saklama, demo modu ve sorun giderme.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): varlıklar, güven sınırları, tehditler ve önlemler.
- [docs/COMPLIANCE.md](docs/COMPLIANCE.md): ISO 27001 / NIST CSF / CIS kontrol eşlemesi (öz değerlendirme, sertifika değildir).
- [docs/PERFORMANCE.md](docs/PERFORMANCE.md): 1k / 10k / 100k olayla ölçülmüş değerler.
- [docs/IDENTITY.md](docs/IDENTITY.md): MFA, kurtarma kodları, oturumlar, yeniden doğrulama.
- [docs/PERMISSIONS.md](docs/PERMISSIONS.md): uç nokta bazında yetki matrisi (koddan üretildi).
- [docs/OBSERVABILITY.md](docs/OBSERVABILITY.md): Prometheus metrikleri, eşikler ve runbook'lar.
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md).

![SOC paneli](docs/screenshots/dashboard.jpg)

| | |
|---|---|
| ![Vaka çalışma alanı](docs/screenshots/incident-workspace.jpg) | ![Tehdit avı](docs/screenshots/hunting.jpg) |
| ![Tespit kuralları](docs/screenshots/detection-rules.jpg) | ![Playbook'lar](docs/screenshots/playbooks.jpg) |
| ![Varlık envanteri](docs/screenshots/assets.jpg) | ![Açık tema](docs/screenshots/dashboard-light.jpg) |

## Özellikler

### Tespit

Her alarm şu bilgileri taşır: önem derecesi, güven yüzdesi, tespit zamanı, kaynak, açıklama, kanıt olayları, öneriler ve inceleme durumu.

| Kural | Ne zaman tetiklenir |
|---|---|
| Kaba kuvvet | Bir IP veya hesapta, pencere içinde eşik kadar başarısız giriş |
| Parola püskürtme | Tek IP'den çok sayıda farklı hesaba başarısız giriş |
| Başarısız denemelerden sonra başarılı giriş | Kaba kuvvet örüntüsünü izleyen başarılı oturum |
| Kimlik bilgisi doldurma | Birden çok IP'den çok sayıda hesaba, hesap başına az deneme |
| Yeni kaynaktan başarılı giriş | Yeterli geçmişi olan hesapta daha önce görülmemiş ağdan (/24, /64) giriş |
| SQL enjeksiyonu, XSS, dizin geçişi | URL çözülmüş istek satırında imza eşleşmesi. Başarılı (2xx) yanıt puanı yükseltir |
| Anormal istek sıklığı | Kısa pencerede IP başına istek sayısı eşiği aşar |
| Yetkisiz erişim denemeleri | IP başına 401/403 yanıt sayısı eşiği aşar |
| Hassas yol taraması | `/.env`, `/.git`, yönetim panelleri gibi farklı hassas yollara 4xx/5xx istekler |
| Tehdit göstergesi eşleşmesi | Olay, **doğrulanmış** bir IOC (IP veya ağ) ile eşleşir |
| Davranışsal anomali | Isolation Forest modeli, yeterli hacimli bir IP-saat kovasını aykırı bulur |

Yanlış pozitifleri azaltmak için şu önlemler uygulanır:

- İzin listesindeki ağlar (CIDR) tüm dedektörlerde atlanır.
- Aynı kural, boyut ve anahtar için açık bir alarm varken yeni alarm açılmaz. Yeni kanıt mevcut alarma eklenir ve tekrar sayacı artar.
- Aynı olaylar aynı kurala ikinci kez sayılmaz.
- Kimlik bilgisi doldurma tespit edildiğinde, aynı saldırının parçası olan parola püskürtme alarmları aynı vakaya bağlanır.
- Güven puanı, eşiğin ne kadar aşıldığına göre logaritmik artar ve kural bazında bir tavanla sınırlanır.

Tüm eşikler ve ağırlıklar **Threats → Tespit kuralları** ekranından sürümlü olarak değiştirilebilir.

### Sürüm 10 ile gelenler

- **Kimlik:** TOTP MFA (şifreli anahtar, tek kullanımlık adımlar), kurtarma kodları, iki adımlı giriş, kurum MFA zorunluluğu, oturum listesi ve kapatma, kurum oturum politikası, hassas işlemlerde yeniden doğrulama, yeni adresten giriş bildirimi.
- **Kuyruk güvenilirliği:** kira (lease) ile atomik sahiplenme, kira yenileme, çökmüş worker'ın işinin kurtarılması, üstel bekleme, ölü mektup, kurum başına seri tespit, düzgün kapanma, geri basınç (503), kuyruk ekranı. Birden çok worker PostgreSQL üzerinde test edildi.
- **SOC özet tabloları:** saatlik rollup'lar olay eklemeyle aynı işlemde güncellenir, tazelik denetimi ve ham sorguya geri dönüş.
- **Korelasyon V4** (varsayılan kapalı): çok aşamalı, çoklu hesap, risk artışı, yönetici etkinliği, kaynaklar arası, yinelenen etkinlik, taban çizgisi sapması; bastırma ve kural kalitesi.
- **Bağlayıcılar:** auditd, güvenlik duvarı, VPN, AWS CloudTrail, GCP denetim, uygulama kimlik doğrulama, Apache; sentetik örnekler, saat kayması denetimi, satır hata raporu, HMAC imzalı alım.
- **Gözlemlenebilirlik:** çok süreçli Prometheus metrikleri, kazıma belirteci, isteğe bağlı Prometheus/Grafana profili, runbook'lar.
- **İnceleme masası:** kanıta dayalı varlık ilişki grafiği, devir özeti, olay sonrası inceleme, SHA-256'lı kanıt dosyaları ve erişim geçmişi.
- **Yönetişim:** görevler ayrılığı, onay süresi, onay kutusu, playbook sürümleri, gözden geçirme takvimi, günlük denetim zinciri doğrulaması.
- **Uyum çalışma alanı:** kontrol başına sahip, durum, gözden geçirme tarihi, kanıt referansları, iyileştirme görevleri, CSV/Markdown dışa aktarma (öz değerlendirme; sertifika değildir).

### Sürüm 9 ile gelenler

- **Kurumlar (multi-tenancy):** Her kayıt bir kuruma aittir. Yalıtım PostgreSQL satır düzeyi güvenliğiyle (RLS, `FORCE`) veritabanında zorlanır; kurum bağlamı olmayan bağlantı hiçbir satır göremez ve yazamaz. Kullanıcılar birden çok kuruma farklı rollerle üye olabilir; üst çubuktan kurum değiştirilir (oturum anahtarı her geçişte yenilenir).
- **Varlık envanteri:** kategori, işletim sistemi, kritiklik, sahip, ortam, etiketler; son görülme, ilişkili alarm/vaka, risk ve durum gerçek olaylardan hesaplanır; varlık zaman çizelgesi.
- **Davranış analitiği (ML'siz):** olağandışı saatte giriş ve hesap hacmi (yapılandırılabilir taban çizgisi), yetki değişikliği, denetim/yönetim kurcalama, servis kurulumu imzaları, aynı varlıkta çoklu tehdit korelasyonu. Her bulgu `basis` (imza / istatistiksel / korelasyon) ve açıklama taşır.
- **Tespit kuralı yönetimi:** bildirimsel (kod çalıştırılamaz) özel kurallar, sürüm geçmişi, geri alma, sentetik olaylarla test, yerleşik kuralları kapatma, kural etkinlik istatistikleri (kesinlik analist kararlarından).
- **Tehdit avı:** parametreli koşul oluşturucu (ham SQL yok), zaman çizelgesi, kayıtlı/paylaşılan aramalar, CSV dışa aktarma, seçili olaylardan vaka.
- **Vaka çalışma alanı:** öncelik, etiketler, kontrol listesi, iç yorum, bağlantılı vakalar, birleştirme, yükseltme, SLA ve gecikme, MTTD/MTTA/MTTR ölçüleri.
- **Savunma playbook'ları:** sıralı adımlar, koşullar, onay adımları, kuru çalıştırma (varsayılan), iptal, yeniden deneme, vaka başına idempotent çalışma. Keyfi komut yoktur.
- **Alım:** kaynak kaydı, kaynağa özel anahtar, anahtar döndürme (60 dk geçiş), kaynak sağlığı, webhook (JSON), CSV, syslog (RFC 5424/3164); başarısız partiyi arayüzden yeniden deneme.
- **Bildirimler:** uygulama içi bildirim tercihleri; webhook ve e-posta kanalları **varsayılan kapalı**, SSRF korumalı (yalnız HTTPS/443/genel IP, yönlendirme izlenmez), teslimat geçmişi ve yeniden deneme.
- **Denetim:** aranabilir denetim kaydı, kategori, kaynak, önce/sonra değişiklikleri (kimlik bilgisi alanları maskelenir), CSV dışa aktarma, sahip rolüyle çalışan saklama komutu.
- **Arayüz:** kenar çubuğu, açık/koyu tema, genel arama (#vaka, IP, hesap), TR/EN menü, erişilebilirlik iyileştirmeleri.
- **İşletim:** doğrulamalı yedekleme betiği, demo kurumu üreticisi, ölçüm betiği, kontrol eşlemesi ekranı.

### Risk puanı (0–100, açıklanabilir)

Risk puanı şu bileşenlerden oluşur: tespit puanı, güven düzeltmesi, varlık önemi, son 30 gündeki geçmiş alarmlar, aynı vakadaki farklı kurallar (korelasyon), sezgisel IOC izleme listesi ve güncellik düşüşü. Her bileşen arayüzde ve PDF raporunda gerekçesiyle gösterilir. Kategoriler şöyledir: Düşük 0–24, Orta 25–49, Yüksek 50–74, Kritik 75–100. Rastgele ya da uydurma puan kullanılmaz. Ayrıntılar için [docs/DETECTIONS.md](docs/DETECTIONS.md) dosyasına bakın.

### Vaka yönetimi

- Vakalar otomatik oluşur. Analist elle de vaka açabilir.
- İlişkili alarmlar korelasyon penceresi içinde aynı vakada toplanır.
- Vakalar bir sorumluya atanır. Önem derecesi elle geçersiz kılınabilir.
- Vakaya not, kanıt ve ek alarm eklenebilir. Kanıt kaldırma işlemi yumuşaktır, kayıt silinmez.
- Zaman çizelgesi, MITRE teknikleri ve öneriler vaka üzerinde görünür.
- Yaşam döngüsü: **Açık → İnceleniyor → Kontrol altına alındı → Çözüldü → Kapatıldı**. Çözme ve kapatma işlemleri not ister. Kapanmış bir vaka, not girilerek yeniden açılabilir.
- Vaka listesinde arama, filtre, sıralama ve sayfalama vardır. Liste CSV veya JSON olarak, vaka ise PDF veya JSON rapor olarak indirilebilir.
- Her değişiklik vaka geçmişine ve denetim kaydına yazılır.

### Tehdit istihbaratı

- MITRE ATT&CK eşlemesi ve kapsam tablosu.
- IOC yönetimi: IP, ağ (CIDR), alan adı, URL, user-agent ve hesap türleri desteklenir. IP ve ağlar adres olarak, hesaplar birebir, alan adı, URL ve user-agent göstergeleri ise olay metninde alt dize olarak eşleştirilir.
- Yerel IOC dosyası (`INTEL_FILE`) ve yerel IP konum/itibar eşlemesi (`IP_FEED`).
- IP bağlam sorgusu.
- Ücretli bir servis veya API anahtarı gerekmez.
- **Doğrulanmış** (analist ya da dosya kaynaklı) ve **sezgisel** (CyberShield'in kendi izleme listesi) göstergeler her yerde ayrı etiketlenir. Yalnızca doğrulanmış göstergeler alarm üretir.

### Otomatik yanıt

- Dry-run modu varsayılan olarak açıktır. Politikalar yalnızca ne yapılacağını kaydeder.
- Eylemler şunlardır: yöneticileri bilgilendirme, IP'yi izleme listesine alma, geçici IP kısıtlaması, hesap koruma önerisi ve inceleme raporu.
- IP kısıtlaması ve hesap koruma **her zaman yönetici onayı ister**. Onaylanan IP kısıtlaması yalnızca `/api/response/blocklist` listesine eklenir. Güvenlik duvarına aktarmak operatörün kontrolündedir. CyberShield dış altyapıyı değiştirmez.
- Kilitlenme koruması şu adresleri kısıtlamaz: korunan ağlar, tespit izin listesi ve son 7 günde CyberShield'e başarıyla giriş yapmış IP'ler.
- Her eylem geçmişte tutulur ve geri alınabilir.

### SOC paneli ve arayüz

- Türkçe arayüz, koyu ve açık tema, kenar çubuğu. Sayfalar: Dashboard, Incidents, Threats, Hunting, Logs & Events, Assets, Detection Rules, Playbooks, Response, Intelligence, Reports, System ve Settings.
- Paneldeki tüm sayılar veritabanından gelir. Sabit veya örnek istatistik yoktur.
- Yükleniyor, boş, hata ve bağlantı kopuk durumları ayrı gösterilir.
- WebSocket ile canlı güncelleme yapılır. Bildirim zili vardır.

### Gözlemlenebilirlik ve raporlama

- Loglar stdout'a JSON satırları olarak yazılır. Her yanıtta `X-Request-ID` başlığı bulunur.
- `/api/health` oturum gerektirmez ve ayrıntı vermez. `/api/health/details` veritabanı, Redis, worker sinyalleri ve kuyruk durumunu gösterir. `/api/metrics` Prometheus biçimindedir ve yalnızca Admin erişebilir.
- Yönetici özeti, tehdit, risk ve etkinlik raporları CSV, JSON ve PDF olarak alınabilir. PDF'lerde Türkçe karakterler desteklenir.
- CSV çıktıları formül enjeksiyonuna karşı korunur.

## Mimari

```
                 ┌──────────────┐
  Tarayıcı ────▶ │ web (nginx)  │  statik arayüz + /api ters vekil, güvenlik başlıkları
                 └──────┬───────┘
                        │ HTTP / WebSocket
                 ┌──────▼───────┐        ┌─────────┐
                 │ api (FastAPI)│◀──────▶│ redis   │ hız sınırı, canlı yayın (pub/sub)
                 └──────┬───────┘        └────▲────┘
                        │ SQL (shield rolü)     │
                 ┌──────▼───────┐               │
                 │ PostgreSQL 16│◀──────────────┤
                 └──────▲───────┘               │
          ┌─────────────┴──────────┐            │
   ┌──────┴──────┐          ┌──────┴──────┐     │
   │ worker      │          │ insights    │─────┘
   │ ayrıştırma, │          │ Isolation   │
   │ tespit,     │          │ Forest,     │
   │ korelasyon, │          │ anomali     │
   │ yanıt       │          │ alarmları   │
   └─────────────┘          └─────────────┘
```

`migrate` ve `keys` tek seferlik servislerdir. `keys`, veritabanı parolalarını ilk açılışta üretir. `migrate`, Alembic geçişlerini veritabanı sahibi rolüyle çalıştırır. Uygulama en az yetkiye sahip `shield` rolüyle bağlanır. Ayrıntılar için [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) dosyasına bakın.

## Kurulum

Docker Compose v2 ile proje kökünde çalıştırın.

Kısa yol: `scripts/start.sh` (yığını derler, sağlığı bekler; `--monitoring` Prometheus ve Grafana'yı da başlatır). Sorun olursa `scripts/diagnose.sh` salt okunur bir özet verir.

```sh
cp .env.example .env        # isteğe bağlı; varsayılanlar yerel kullanım içindir
docker compose up -d --build
docker compose exec api python -m app.bootstrap
# İlk yöneticinin yeni kurum oluşturabilmesi için (sahip rolüyle çalışır):
docker compose run --rm migrate python -m app.maintenance platform-admin <kullanıcı>
# İsteğe bağlı: ayrı bir DEMO kurumu ve sentetik veri
docker compose exec api python -m app.demo --admin <kullanıcı>
```

Servislerin hazır olmasını bekleyin (`docker compose ps`). Bootstrap komutu yalnızca kullanıcı tablosu boşken çalışır. Demo kurumu her zaman ayrı bir kurumdur, adında ve arayüzde "DEMO" etiketi taşır, yalnız RFC 5737 belge adreslerini kullanır ve mevcut hiçbir veriyi değiştirmez.

**TLS denetleyen kurumsal vekil arkasında derleme:** vekilin CA dosyasını BuildKit gizli verisi olarak verin. CA imaja yazılmaz, sertifika doğrulaması açık kalır:

```sh
EXTRA_CA_FILE=/yol/kurumsal-ca.pem docker compose -f compose.yaml -f compose.ca.yaml up -d --build
```

- Kullanıcı adı 3–50 karakter olmalıdır: ASCII harf, rakam, nokta, tire veya alt çizgi.
- Parola 12–128 karakter olmalı ve kullanıcı adını içermemelidir. Parolayı terminalde iki kez girersiniz.

Ardından <http://localhost:8080> adresini açın. Sonraki başlatmalarda `docker compose up -d` yeterlidir.

Web arayüzü yalnızca yerel makinede, 8080 portunda yayınlanır. API portunu doğrudan yayınlamayın.

`data`, `owner` ve `client` birimlerini birlikte koruyun. Bu birimleri silerseniz veriler ve veritabanı anahtarları kaybolur.

### Log alımı

- **Arayüzden:** Logs & Events sayfasından dosya yükleyin. En fazla 1 MiB.
- **API ile:** Settings → Log kaynağı anahtarları bölümünden bir anahtar oluşturun ve şu isteği gönderin:

  ```sh
  curl -X POST "http://localhost:8080/api/ingest?kind=linux" \
       -H "Authorization: Bearer <anahtar>" \
       -H "Idempotency-Key: host1-2026-12-20-001" \
       -H "Content-Type: text/plain" --data-binary @auth.log
  ```

  `kind` değeri `linux`, `nginx`, `json`, `windows`, `syslog` veya `csv` olabilir. Log kaynakları ve kaynağa özel anahtarlar Logs & Events → Log kaynakları bölümünden yönetilir. JSON gönderen sistemler için `POST /api/ingest/webhook` (JSON nesnesi ya da dizisi, `json` türünde anahtar) kullanılabilir. `Idempotency-Key` başlığı isteğe bağlıdır. Aynı anahtarla tekrar gönderilen istek, yeni bir parti oluşturmadan ilk partiyi döndürür.

**Windows Security logları:** PowerShell 7'de, Security günlüğünü okuma yetkisi olan bir oturumda çalıştırın. Oluşan dosyayı `windows` türünde yükleyin.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 2000 |
  ForEach-Object {
    $_ | Select-Object Id,MachineName,@{n='TimeCreated';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Properties |
      ConvertTo-Json -Depth 4 -Compress
  } | Set-Content -Encoding utf8NoBOM security.jsonl
~~~

## Yapılandırma

Ortam değişkenleri `.env` dosyasından ya da kabuktan okunur. Örnek için `.env.example` dosyasına bakın.

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `ORIGIN` | `http://localhost:8080` | Tarayıcının kullandığı kök adres. `Origin` başlığı bununla birebir eşleşmeyen yazma istekleri reddedilir. Biçim geçersizse API başlamaz. |
| `TRUST_PROXY` | `1` | `1` olduğunda istemci IP'si nginx'in `X-Real-IP` başlığından alınır. API vekil olmadan yayınlanıyorsa `0` yapın. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` veya `ERROR`. |
| `APP_VERSION` | `9.1.0` | Sağlık ve System ekranında gösterilen sürüm. |
| `INTEL_FILE` | boş | api konteyneri içindeki yerel IOC dosyasının yolu. Satır başına bir IP/CIDR ya da `[{kind, value, confidence, severity, description}]` biçiminde JSON. Bu dosyadaki göstergeler "doğrulanmış" sayılır. Dosyayı bir Compose override ile bağlayın. |
| `IP_FEED` | boş | Yerel IP zenginleştirme eşlemesi, örneğin `{"203.0.113.7": {"location": "TR", "risk": 7}}` (`risk` 0–10). |
| `REDIS_HOST` | `redis` | Redis sunucusunun adı. |
| `DB_HOST` | `db` | PostgreSQL sunucusunun adı. |
| `CS_EXTERNAL_NOTIFICATIONS` | `0` | `1` olmadıkça webhook/e-posta gönderilmez (kanallar ayrıca varsayılan kapalıdır). |
| `CS_SMTP_HOST`, `CS_SMTP_PORT`, `CS_SMTP_FROM`, `CS_SMTP_USER`, `CS_SMTP_PASSWORD` | boş / `587` | E-posta kanalı için SMTP (STARTTLS). |

Tespit eşikleri, izin listesi, korelasyon penceresi, yanıt politikaları, dry-run modu, korunan ağlar ve log saklama süresi arayüzden yönetilir ve veritabanında saklanır.

## Roller ve yetkiler

Yetki denetimi backend'de, her istek için merkezi bir rol tablosuyla yapılır. Tabloda eşleşmeyen her uç nokta yalnızca Admin'e açıktır.

| İşlem | Viewer | Analyst | Admin |
|---|:-:|:-:|:-:|
| Panel, log, alarm, vaka, istihbarat, rapor okuma | ✓ | ✓ | ✓ |
| Vaka oluşturma, güncelleme, not, kanıt ve alarm ekleme | | ✓ | ✓ |
| IOC ekleme ve pasifleştirme, yanıt eylemi talep etme | | ✓ | ✓ |
| Yanıt onayı, reddi ve geri alma; politika ve mod ayarları | | | ✓ |
| Tehdit avı, kayıtlı arama, avdan vaka, playbook kuru çalıştırma, vaka görevleri/bağlantı/birleştirme/yükseltme | | ✓ | ✓ |
| Tespit kuralları, özel kurallar, varlıklar, kullanıcılar, denetim kaydı, log kaynakları ve anahtarları, bildirim kanalları, playbook onayı, saklama süresi, metrikler | | | ✓ |
| Kurum oluşturma ve kuruma üye ekleme | | | platform yöneticisi |
| Onay kutusu, kanıt dosyası indirme/yükleme, olay sonrası inceleme, alarm bastırma | | ✓ | ✓ |
| Yönetişim ayarları, uyum çalışma alanı düzenleme, kanıt dosyası kaldırma, kuyruk ve metrikler | | | ✓ |

Uç nokta bazında tam liste ve yeniden doğrulama isteyen işlemler: [docs/PERMISSIONS.md](docs/PERMISSIONS.md).

Roller kurum başınadır: aynı kullanıcı bir kurumda Admin, diğerinde Viewer olabilir.

## Güvenlik modeli

- Parolalar Argon2id ile saklanır. İsteğe bağlı (kurum düzeyinde zorunlu kılınabilen) TOTP MFA vardır; ayrıntı [docs/IDENTITY.md](docs/IDENTITY.md).
- Oturumlar opak, `HttpOnly` çerezlerdir. 15 dakika hareketsizlikte, her durumda en geç 8 saatte sona erer. Kurum değiştirildiğinde oturum anahtarı yenilenir (eski anahtar geçersiz olur).
- Kurum yalıtımı PostgreSQL RLS ile veritabanında zorlanır (`FORCE ROW LEVEL SECURITY`, bağlam yoksa hiçbir satır). RLS dışındaki iki tablo (log anahtarları, denetim kaydı) uç noktalarda açıkça süzülür ve testlerle doğrulanır.
- CSRF koruması iki denetimle yapılır: `Origin` başlığının birebir eşleşmesi ve `X-CSRF: 1` başlığı.
- Hız sınırları: IP başına dakikada 10 giriş denemesi ve 240 API isteği.
- Denetim kaydında uygulama rolünün yalnızca `SELECT` ve `INSERT` yetkisi vardır. Kayıtlar uygulamadan değiştirilemez veya silinemez. Vaka geçmişi de değiştirilemez.
- Veritabanı sahibi ile uygulama rolü ayrıdır. Şema geçişleri yalnızca sahip rolüyle çalışır.
- nginx şu başlıkları ekler: CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy` ve COOP. Sunucu sürümü gizlenir.
- Konteynerler `no-new-privileges` ile çalışır. Uygulama konteynerleri root olmayan kullanıcıyla ve tüm Linux yetenekleri kaldırılmış olarak çalışır.
- İşlenmeyen hatalar istemciye ayrıntı sızdırmaz. Yanıt yalnızca istek kimliğini içerir.
- Otomatik yanıt hiçbir dış sistemi değiştirmez ve onaysız hiçbir kullanıcıyı engellemez.

## Testler

```sh
# Backend (Python 3.12)
cd backend
pip install -r dev.txt
ruff check . && ruff format --check .
python -m pytest -q
# PostgreSQL RLS yalıtım testleri (geçici veritabanı oluşturur ve siler):
CS_PG_URL=postgresql+psycopg://postgres:<parola>@127.0.0.1/postgres python -m pytest -q tests/test_tenancy_pg.py

# Frontend (Node 22)
cd frontend
npm ci
npm run build      # TypeScript denetimi + Vite derlemesi
```

Uçtan uca test için Linux, Docker Compose v2, Node 22 ve boş bir 8080 portu gerekir:

```sh
npm install --no-save --prefix tests/e2e playwright@1.56.1
tests/e2e/node_modules/.bin/playwright install --with-deps chromium
bash tests/e2e/run.sh
```

Betik ayrı bir Compose projesi kurar ve çıkışta yalnızca bu test projesinin birimlerini siler. Gerçek verilerle çalıştırmayın: `compose_check.py` geçici bir yönetici oluşturur.

Testler yalnızca sentetik olaylar kullanır. Hiçbir dış sisteme bağlanmaz.

GitHub Actions her push ve pull request'te Ruff, pytest (PostgreSQL servisiyle RLS testleri dahil), pip-audit, npm audit, arayüz derlemesi ve Compose uçtan uca testini çalıştırır.

## Yedekleme ve geri yükleme

`scripts/backup.sh` yedeği alır, `sha256` özetini yazar ve yedeği **yeni, geçici** bir veritabanına geri yükleyip tablo satır sayılarını kaynakla karşılaştırır; ardından geçici veritabanını siler. Kaynak veritabanı yalnızca okunur.

```sh
# Doğrulamalı yedek (db konteyneri içinde, sahip rolüyle)
docker compose exec -T db sh -c 'PGPASSWORD=$(cat /owner/postgres) PGUSER=postgres PGHOST=127.0.0.1 bash -s /tmp/backups' < scripts/backup.sh
docker compose cp db:/tmp/backups ./backups

# Basit yedek
docker compose exec -T db sh -c 'pg_dump -U postgres -Fc shield' > shield-$(date +%F).dump

# Geri yükleme (boş bir veritabanına)
docker compose stop web api worker insights
docker compose exec -T db sh -c 'pg_restore -U postgres -d shield --clean --if-exists' < shield-YYYY-MM-DD.dump
docker compose up -d
```

Veritabanı parolaları `owner` ve `client` birimlerindedir. Tam bir felaket kurtarma için bu birimleri de güvenli biçimde yedekleyin. Ayrıntılar için [docs/OPERATIONS.md](docs/OPERATIONS.md) dosyasına bakın.

## Yükseltme

### 010'dan 014'e (10.0.0)

1. Önce yedek alın ve `scripts/backup.sh` ile doğrulayın.
2. `docker compose stop web api worker insights && docker compose up -d --build`. `keys` servisi eksik `data_key` ve `metrics_token` dosyalarını oluşturur (mevcut anahtarlara dokunmaz). `docker compose logs migrate` çıktısında 010→011→012→013→014 görünmelidir.
3. 012 mevcut olaylardan rollup tablolarını kurum başına doldurur; büyük veritabanlarında bu birkaç dakika sürebilir.
4. `docker compose exec api python -m app.maintenance rollup-rebuild` gerekmez ama zararsızdır; `audit-verify` ile zinciri doğrulayın.
5. `data_key` dosyasını (`client` birimi) veritabanı yedeğinden ayrı yedekleyin: kaybolursa MFA anahtarları çözülemez.

Geçişler yalnız ekleme yapar (yeni tablo, sütun, indeks, RLS politikası); mevcut satır silinmez veya değiştirilmez (012 yalnız yeni rollup tablolarına yazar). Korelasyon kuralları yükseltmeden sonra kapalıdır.

### 009'dan 010'a (9.1.0)

1. Önce yedek alın ve `scripts/backup.sh` ile doğrulayın.
2. `docker compose stop web api worker insights && docker compose up -d --build`; `docker compose logs migrate` çıktısında "Running upgrade 009 -> 010" görünmelidir.
3. `docker compose run --rm migrate python -m app.maintenance audit-verify` ile zincirin sağlam olduğunu doğrulayın.

010 geçişi denetim kaydına kurum başına SHA-256 hash zinciri ekler (`chain_seq`, `prev_hash`, `hash`). Mevcut kayıtlar id sırasıyla zincire bağlanır; silinen veya değiştirilen kayıt yoktur. Geri alma (`downgrade`) yalnız zincir sütunlarını ve tetikleyiciyi kaldırır.

### 008'den 009'a (9.0.0)

1. Önce yedek alın ve `scripts/backup.sh` ile doğrulayın.
2. `docker compose stop web api worker insights && docker compose up -d --build`; `docker compose logs migrate` çıktısında "Running upgrade 008 -> 009" görünmelidir.
3. İlk yöneticiye platform yetkisi verin: mevcut Admin kullanıcıları geçişte otomatik olarak platform yöneticisi yapılır; sonradan eklenenler için `python -m app.maintenance platform-admin` kullanın.

009 geçişi `organizations` ve `memberships` tablolarını, kurumlar için `org_id` sütunlarını, RLS politikalarını ve V9 tablolarını ekler. Mevcut tüm veriler "Varsayılan kurum"a (id 1) atanır, mevcut kullanıcılar aynı rolle bu kuruma üye yapılır. Silinen veri yoktur. Geçiş tek işlemde çalışır; hata olursa veritabanı 008'de kalır.

### 007'den 008'e

1. Önce yedek alın (yukarıya bakın).
2. Yazma işlemlerini durdurun ve yeni sürümü başlatın:

   ```sh
   docker compose stop web api worker insights
   docker compose up -d --build
   docker compose logs migrate     # "Running upgrade 007 -> 008" görünmeli
   ```

008 geçişi şunları yapar:

- Mevcut tablolara yalnızca **sütun ekler**.
- Yeni tablolar oluşturur: assets, iocs, incident_evidence, response_policies, response_actions, ip_restrictions ve heartbeats.
- Vaka başlık ve önemlerini geriye dönük doldurur.
- Varsayılan yanıt politikalarını dry-run modunda ekler.

Mevcut alarm, vaka ve geçmiş kayıtları korunur. Geçiş tek işlemde çalışır. Hata olursa veritabanı 007'de kalır.

### 006'dan 007'ye

007 geçişi, kayıtlı konum ve itibar verilerini koruyarak anomali bulgularını zaman sırasıyla yeniden üretir. Büyük geçmişte süre ve bellek gereksinimi artar. Geçişin bitmesini bekleyin ve kalıcı birimleri silmeyin.

## Sorun giderme

| Belirti | Olası neden ve çözüm |
|---|---|
| Girişte "403" ya da yazma işlemleri reddediliyor | `ORIGIN` değeri, tarayıcı adres çubuğundaki kök adresle birebir aynı olmalıdır (şema, ana bilgisayar ve port). |
| Panelde "Bağlantı yok" | WebSocket kesildi. nginx'in `/api/live` için `Upgrade` başlığını ilettiğini ve API'nin sağlıklı olduğunu denetleyin. |
| System ekranında worker "sinyal yok" | `docker compose logs worker` çıktısına bakın. Worker her 10 saniyede bir sinyal yazar. Konteyner sağlık denetimi 60 saniyeden eski sinyali sağlıksız sayar. |
| Loglar yüklendi ama alarm yok | Eşikleri Threats → Tespit kuralları ekranından ve kaynak IP'nin izin listesinde olup olmadığını denetleyin. Logs & Events ekranında partinin "işlendi" durumunu görün. |
| Anomali "Model bekliyor" | Isolation Forest en az 48 geçmiş IP-saat örneği ister. Bu sürede kural tabanlı tespit çalışmaya devam eder. |
| `docker compose build` sırasında `CERTIFICATE_VERIFY_FAILED` | Kurumsal bir TLS vekili pip veya npm bağlantısını kesiyor. `EXTRA_CA_FILE=... docker compose -f compose.yaml -f compose.ca.yaml up --build` kullanın. TLS doğrulamasını kapatmayın. |
| api konteyneri yeniden oluşturulduktan sonra 502 | 9.0 öncesi nginx yapılandırması API adresini yalnız başlangıçta çözüyordu. 9.0 ile Docker DNS'i istek anında kullanılır; eski bir `nginx.conf` kullanıyorsanız güncelleyin. |
| Kurum değiştirdikten sonra canlı bağlantı kısa süre kopuyor | Beklenen davranış: oturum anahtarı yenilenir, WebSocket yeni anahtarla yeniden bağlanır. |

## Bilinen sınırlamalar

- **Ölçek:** Birden çok worker süreci PostgreSQL üzerinde test edildi (eşzamanlı ve sıralı işleme aynı sonucu verir, çökme kurtarılır). Bir kurumun tespiti seri yürür (kurum başına kilit); paralellik kurumlar arasındadır. Birden çok API kopyası test edilmedi; HTTP metrikleri Redis'te paylaşılır.
- **Performans:** Tek makinede ölçülen değerler [docs/PERFORMANCE.md](docs/PERFORMANCE.md) dosyasındadır. Ölçümler süreç içi istemciyle yapıldı (ağ ve nginx yok); üretim kapasitesi olarak yorumlanmamalıdır.
- **IP itibarı:** Dış bir itibar servisi yoktur. Konum ve itibar yalnızca yerel `IP_FEED` eşlemesinden gelir. Alan adı, URL ve user-agent göstergeleri basit alt dize eşleşmesiyle aranır. Dosya hash'i türü yoktur.
- **Web imzaları:** İmza tabanlıdır. Kodlanmış veya gizlenmiş saldırıların bir kısmını kaçırabilir. Bir WAF'ın yerini tutmaz.
- **Yanıt:** IP kısıtlaması yalnızca bir liste üretir. Güvenlik duvarına aktarma ve hesap kilitleme operatörün sorumluluğundadır.
- **Kimlik:** TOTP MFA vardır; SSO/OIDC, WebAuthn ve özel roller yoktur.
- **Çok kiracılık:** Yalıtım PostgreSQL RLS'e dayanır; SQLite birim testlerinde RLS yoktur (yalıtım PG testleriyle doğrulanır). Kural sürüm numaraları kurumlar arasında küresel sıralıdır. Kurum silme ve kurumlar arası veri taşıma yoktur.
- **Denetim bütünlüğü:** Uygulama rolü için ekleme-yalnızdır ve kurum başına SHA-256 hash zinciriyle korunur (`GET /api/audit/verify`, `app.maintenance audit-verify`). Veritabanı sahibi rolüne sahip biri zinciri baştan yeniden hesaplayabilir; buna karşı zincir başı hash'lerini düzenli olarak veritabanı dışına kaydedin. Harici WORM depolama yoktur.
- **Arayüz dili:** V10 ekranları yapılandırılmış anahtarlarla (TR/EN) çevrilir. Eski ekranlar hâlâ sözlük tabanlı DOM çevirisini kullanır; sözlükte olmayan metinler ve sunucu hata mesajlarının çoğu Türkçe kalır.
- **Kanıt deposu:** Dosyalar veritabanında SHA-256 ile saklanır, en fazla 5 MiB; dış zaman damgası, imza veya değişmez depolama yoktur.
- **Bağlayıcılar:** Biçimler yaygın örneklere göre yazıldı ve sentetik örneklerle test edildi; gerçek ürün çıktılarının tüm varyasyonlarıyla doğrulanmadı.
- **Davranış analitiği:** Taban çizgileri basit istatistiklere dayanır (saat dağılımı, medyan × katsayı); mevsimsellik ve tatil etkileri modellenmez.

## Üretim için öneriler

- Web servisini TLS sonlandıran bir ters vekilin arkasına alın ve `ORIGIN` değerini `https://` adresiyle ayarlayın.
- PostgreSQL için düzenli `pg_dump` yedeği alın ve geri yüklemeyi düzenli olarak deneyin.
- `/api/metrics` uç noktasını Prometheus ile toplayın. Konteyner sağlık durumlarını izleyin.
- JSON logları merkezi bir log sistemine aktarın.
- Dry-run modunu, politikaların ürettiği simülasyonları bir süre inceledikten sonra kapatın.
- Korunan ağlara yönetim ağlarınızı ekleyin. Bilinen tarayıcı ve izleme sistemlerini tespit izin listesine ekleyin.
- Bağımsız bir güvenlik değerlendirmesi ve kendi trafiğinizle yük testi yapın.

## Yol haritası

- Dosya hash'i IOC türü ve alan bazlı (alt dize yerine) gösterge eşleştirmesi.
- STIX/TAXII ile dış istihbarat beslemeleri (isteğe bağlı).
- SSO (OIDC, PKCE) ve WebAuthn.
- Denetim zinciri başı için dış WORM depolama veya zaman damgası servisi.
- Özel roller ve ayrıntılı izinler.
- Çok API kopyasıyla yük testi; uzun süreli dayanıklılık testi.
- Eski ekranların tamamının yapılandırılmış çeviri anahtarlarına taşınması.
- Kural birim testleri için sentetik saldırı senaryosu kütüphanesi.
- Güvenlik duvarı entegrasyonları için onaylı, geri alınabilir bağlayıcılar.

## Geliştirme günlüğü

Sürüm notları `CHANGELOG.md`, uygulama ayrıntıları, test sonuçları ve sonraki adımlar `DEVELOPMENT_PROGRESS.md` dosyasında, önceki aşamaların planı ise `PROGRESS.md` dosyasında tutulur.

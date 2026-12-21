## Oturum — 21 Aralık 2026 · Sürüm 12.0.2

İlk 12.0.1 yaması yeterli olmadı: PostgreSQL 16, 010 migration’ında `audit_log` bileşik türünün eski biçimiyle `org_id` alanını çözemedi. Migration 010 artık hash fonksiyonuna satır kaydı değil skaler değerler geçiriyor; trigger, geçmiş satır zincirleme ve doğrulama aynı alan sırasını kullanıyor. PostgreSQL 16’da boş veritabanı 001 → 016 ve içinde bir audit satırı olan 009 → 016 yükseltildi; audit doğrulaması `1|t` döndü. Bu düzeltme 12.0.2 paketine girdi. Kullanıcının başarısız migration’ı rollback oldu; volume’u silmeden yeni paketi açıp `docker compose up -d --build` çalıştırmalı. Docker Compose runtime bu ortamda çalıştırılmadı.

12.0.1 notu ilk yamanın başarılı olduğunu fazla erken varsaymıştı; kullanıcıdaki hata bunu çürüttü. Bu kayıt onun yerine gerçek 12.0.2 kontrolünü belgeliyor.

# CyberShield · DEVELOPMENT_PROGRESS

Bu dosya her büyük geliştirme partisinden sonra güncellenir. Başka bir oturum (insan ya da yapay zekâ) bu dosyayı okuyarak kaldığı yerden devam edebilmelidir.

## Oturum — 21 Aralık 2026 · Sürüm 12.0.0

### 1. Performans

analytics.py hesap başına kayan 60 günlük saat dağılımı ve hacim ön filtresi kullanır. 2000 sınırı aşılırsa eski örnekleme korunur. rollup.py ilk saatin kısa tarafını işler, gerekirse ön eki saatlik toplamdan çıkarır ve en yüksek altı değeri sınırlı yığınla seçer. test_v10_rollup.py ve test_v10_queue_pg.py sınırları denetler. V11 başlangıç 202/202, ilk grup 108/108, son düzeltme sonrası RLS ve doğruluk 30/30. EXPLAIN ANALYZE ilk 100 binlik planda kısmi sayım 2,14 ms'den 0,4 ms altına indi. 3568 geçmiş sorgusu tek okumaya indi, üç veritabanında aynı bulgular, uygulama medyanı 2312 → 203 ms.

V11 yöntemini aynı makinede tekrarladık. PostgreSQL 16.2 UTC, Redis 7.4.2, 7 tohumu, sabit 09:03:31 UTC, tek kurum/worker, 5000 satırlık partiler, her sürüm ve boyut için üç yeni veritabanı. İlk POST'tan worker bitimine kadar hız, toplam rollup.apply süresi ve bir ısınma sonrası 40 adet 24 saatlik TestClient isteğinin p50/p95 medyanları. Ham veriler, IP, özetler, denetim zinciri ve alarm adetleri doğrulandı.

| Olay | Olay/sn V11 → V12 | p50 ms | p95 ms | Özet ms | Alarm |
|---:|---:|---:|---:|---:|---:|
1000 0 0
10000 0 0
100000 0 0

100 binde +%162 alım. İlk kısa örnekte p95 +1,4 ms olduğu için aynı altı veritabanı üzerinde dönüşümlü üç çift, 150'şer istek tekrarlandı. p50 46,1 → 43,6, p95 60,1 → 59,9 ms. Gecikme yaklaşık aynı. Tarihsel 939 olay/sn ve 58,6 ms farklı oturumdan. Düşük hacimde özet yazım maliyeti yükseldi. Çok yoğun hesaplarda eski örnekleme maliyeti sürüyor. Sonraki adım OIDC.

### 2. Kurumsal giriş

oidc.py, main.py, identity.py, operations.py, orgs.py, frontend giriş ve yeniden doğrulama, nginx ve HTTPX bağımlılığı güncellendi. RS256 sabit anahtar, kod + PKCE, tek kullanımlık tarayıcı bağı, nonce, auth_time, kurum, değişmez subject → kullanıcı UUID ve üyelik rolü denetimi. Mevcut MFA, geçerlilik üst sınırı, yeniden giriş ve yerel parola politikası korunur. Platform yöneticisine SSO oturumu verilmez. Yerel taklit sağlayıcı ile CI kapsamındaki test_v12_oidc.py dahil 38/38, RLS ve WebSocket dahil. Frontend üretim derlemesi geçti. Gerçek IdP ve anahtar rotasyonu denenmedi. Sırada imzalı dışa aktarım var.

### 3. Denetim

audit_bundle.py ve main.py mevcut /api/audit/verify ve maintenance audit-verify denetimini kullanır. Admin için tek kurumlu anlık görüntü, Ed25519 imzası, bağımsız açık anahtarla çevrimdışı sıra, baş ve içerik doğrulaması. SSO oturum kimliği için kullanıcının kendi oturumunu kapatma yolu korundu. test_v12_audit.py dahil PostgreSQL, RLS ve kuyruk 25/25 geçti. 50 bin kayıt veya 32 MiB üzerinde çıktı reddedilir. Saklama politikasından önceki tarihçe ancak bağımsız saklanmış bir çıpayla kanıtlanabilir. Sırada STIX var.

### 4. STIX 2.1

stix.py, main.py, 016, nginx, requirements ve test_v12_stix.py. Admin, 1 MiB/500 nesne, tek işlem, değişmez paket, RLS ve sürüm denetimi. Dört nesne türü için stix2 doğrulaması ve kapalı ilişki referansları. Basit eşitlikler doğrulanmış IOC olarak mevcut eşleştiriciye gider, süresi dolan veya iptal edilenler devre dışıdır. 016 ileri yönlüdür, kurulum iki kez çalıştırıldı. PostgreSQL içe/dışa aktarım, ret, iptal ve izolasyon 18/18. Keyfi desenler, gelecek tarihli göstergeler ve harici referanslı ilişkiler desteklenmiyor. Sırada güvenlik kontrolleri var.

### 5. Güvenlik

main.py, observability.py, nginx, Dockerfile, CI ve test_v12_hardening.py. Mevcut 240/dk IP sınırı yanında alım IP ve anahtar başına 120/dk, OIDC başlangıç ve dönüş toplam 10/dk, paket işlemleri 20/dk. Uvicorn ve nginx erişim kayıtları kapalı, yapılandırılmış hata kaydında istisna sınıfı kalır. 45/45 test, RLS dahil. pip-audit ve npm audit --omit=dev temiz. Gitleaks 8.24.3 eski sahte test anahtarını ve reddedilen parola testini işaretledi. Yalnız bu iki tarihsel parmak izi hariç tarama temiz. GitHub Actions uzaktan çalıştırılmadı. Sırada operasyon doğrulaması var.

### 6. Operasyon ve teslim

main.py, soc.py, metrics.py, deploy/prometheus, Compose, .env.example, CI, docs/OPERATIONS.md ve CHANGELOG güncellendi. /api/livez, /api/ready ve üç göstergeyle alım gecikmesi ve kuyruk izlenebilir. test_v12_ops.py, kuyruk, metrik ve RLS grubu 31/31 geçti. Ek MFA tamamlama, STIX, hazırlık ve RLS 19/19. Dolu PostgreSQL 015 kopyasında 016 iki kez çalıştırıldı, olay ve özet 100000/100000, zincir sağlam. Compose 2.35.1 varsayılan, CA + monitoring ve enterprise + monitoring yapılandırmalarını doğruladı. Enterprise yapılandırması sadece yol değerleriyle denetlendi. Sokete erişilemediği için Docker çalışma zamanı, konteyner E2E ve canlı Prometheus/Grafana doğrulanmadı.

Son PostgreSQL regresyonu 220/220, atlama yok. Starlette TestClient kullanımdan kaldırma uyarısı sürüyor. Ruff, TypeScript, Vite ve YAML doğrulaması geçti. Performans rakamları ilk iş paketi sırasında toplandı. Takip işi, izole trafikle gerçek IdP, anahtar rotasyonu ve çok kurumlu üretim benzeri yük altında gecikme ölçümü.

## Oturum — 21 Aralık 2026 · Sürüm 11.0.0

### 1. SOC ve kısmi saat doğruluğu

- V10 başlangıç testi PostgreSQL ile 199/199 geçti. Aynı IP hem ilk kısmi saatte hem tam saatlerde görülünce V10'un metne çevirdiği INET adresi ağ maskesiyle ikinci kez sayılıyordu. 10 bin olayda 454 yerine ham verideki 253 kaynak doğrulandı. Birleşim artık PostgreSQL'de INET kullanıyor. İkinci DISTINCT kaldırıldı.
- V10 EXPLAIN (ANALYZE, BUFFERS) çıktısında 10 bin olayda ilk akış sorgusu 17,81 ms sürdü. Sınırlandırılmış alt sorguyla ilk deneme 10 bin olayda 32,60 ms medyanla geriledi ve çıkarıldı. İlişkili alt sorgu 10 bin olayda 20,86 → 0,147 ms sağlasa da aynı üç 100 binlik veritabanında otuzar dönüşümlü denemede 0,591 → 0,758, 0,694 → 0,878 ve 0,730 → 0,853 ms sürdü. Bu nedenle akış sorgusu V10 haliyle bırakıldı. Geri alma sonrası 28/28 geçti. Mevcut birincil anahtar yeterli. Durum ve öncelik sayaçları aynı gruplamadan, alarm şiddetleri zaman serisinden, iki varlık türü tek özet sorgusundan geliyor.
- V10'da başarısız olan kısmi saat testi ve son 25 kimlik kontrolü dahil 27/27 geçti. Sıradaki maliyet özet yazımıydı.

### 2. Özet ve alım

- Saatlik artımlı toplama korundu. PostgreSQL'de aynı sütunları taşıyan satırlar dizi parametreleri ve UNNEST ile toplu yazılıyor. Özetler aynı ON CONFLICT işlemini kullanıyor. Ham kayıtlar, olaylar ve özetler kendi mevcut işlem sınırlarında, SQLite yolu değişmedi.
- Özet yazımı sonrasında 27/27, ham kayıt ve olay ekleme sonrasında 27/27 geçti. Tek kurumda daha fazla worker, havuz veya kuyruk sınırı değişikliği için kanıt yok. Sonraki kontrol giriş geçmişi sorgularıydı.

### 3. Kural motoru

- Başarılı ve aday olan hesaplarda her girişe ayrı sorgu yerine tek sıralı okuma yapılıyor. Hesap başına 30 günlük pencere, eşit zamanlarda ham kayıt sırası, bilinen IP ve ağlar korunuyor. Alarm üretimi önceki sırada. Aday yoksa sorgu yok.
- Kiracı ve ilgili kural testleri 86/86 geçti. Geç gelen olay, eşit zaman ve 30 gün sınırı testi ayrıca geçti. 5 bin satırlık partide önceki ve yeni alarm girdileri eşit. Çok yoğun tek hesapta pencerenin bellek kullanımı izlenmeli. Sonraki hedef tazelik sayımıydı.

### 4. Tazelik ve eşzamanlılık

- 100 bin olayda ilk V10 planında her isteğin ham sayımı 42,23 ms sürdü. Alembic 015 mevcut rollup_state tablosuna raw_events ekler. Geçiş mevcut veriyi sayar ve bu sırada olay yazımlarını kilitler. Dolu 014 veritabanında 10 bin olayla yükseltme denendi. Üretimde geçişi düşük trafik saatinde uygulayın.
- PostgreSQL tetikleyicileri çağıran rol altında çalışır. RLS, yetkiler ve denetim zinciri değişmedi. Ham ekleme sayacı aynı işlemde güncellenir. Silme veya güncelleme özeti geçersiz kılar. Yeniden oluşturulana kadar ham veri kullanılır. Panel ve doğrulama ayrı ayrı tutarlı birer anlık görüntü okur.
- İlk dört worker denemesinde kilitlenme ve 80 yerine 72 sayımı görüldü. Mevcut kurum kilidi ilk yazımdan önce alındı, saklama ve yeniden oluşturma işlemleri aynı sıraya alındı. Son sürümde izolasyon, eşzamanlılık, geri alma ve özet grubu üç kez 28/28 geçti.

### Aynı veritabanında ayrı ölçümler

014 → 015 yükseltmesi sonrası 10 bin olay üzerinde iki kod yolu dönüşümlü çalıştırıldı. Yazımlar aynı 5 bin kayıtla savepoint içinde geri alındı. Kural ölçümü alarm yazımını dışlar. Süreler medyan ms, satırlar birbirine eklenmez.

| İşlem | Tekrar | Önce | Sonra |
|---|---:|---:|---:|
| Ham kayıt ekleme | 3 | 116,40 | 74,66 |
| Olay ekleme | 3 | 685,56 | 184,32 |
| Artımlı özet | 3 | 119,73 | 74,39 |
| Yeni ağ geçmişi | 3 | 2554,49 | 65,37 |
| Tazelik | 21 | 3,34 | 0,35 |
| Ara panel sürümü, HTTP hariç | 21 | 48,12 | 25,35 |

### Uçtan uca ölçüm

Aynı AMD EPYC 9V74 ortamı, PostgreSQL 16.2 UTC, Redis 7.4.2, Python 3.12. Her sürüm için 1 binde dokuz, 10 ve 100 binde üçer yeni veritabanı, tek kurum, tek worker, parti başına en fazla 5 bin olay. scripts/benchmark.py iş yükü, Linux SSH, tohum 7, veri ve panel zamanı 2026-12-21 09:03:31 UTC. Alım hızı ilk POST'tan worker bitimine kadar, kuyruk boşluğunu doğrulayan bekleme dahil. Özet süresi tüm rollup.apply çağrılarının toplamı. Oturum açıldıktan sonra 24 saatlik SOC için bir ısınma ve 40 yerel TestClient isteği, sıralı dizide sıfırdan başlayan 20 ve 38 indeksleri. Her sütunda tüm geçerli koşuların medyanı. V10'un önceki 106,9 ms ve V9.1'in 448 ms değerleri farklı koşullara ait. Paylaşımlı ortamda özellikle p95 değişken.

İlk üç denemede 1 bin olayın p95 değeri 61,8 → 65,9 ms çıktı. Altı ek çiftte sıra dönüşümlü değiştirildi. Bir kurulumda giriş sınırı HTTP 429 verdi. Ölçüm başlamadan bu çift yeni test Redis örneğinde tekrarlandı. Akış değişikliğinin geri alınmasından sonra 1 ve 10 binde yeniden alım yapıldı. 100 binde yazma kodu değişmediği için aynı üç V11 veritabanı tekrar açıldı, panel yeniden ölçüldü ve ham veri ile zincir yeniden doğrulandı. Bazı testler ve bağımsız ölçümler eşzamanlı yürüdü. Bu sonuçlar tek makineye aittir ve kapasite garantisi vermez.

| Olay | Olay/sn V10 → V11 | p50 ms | p95 ms | Özet ms | Alarm |
|---:|---:|---:|---:|---:|---:|
| 1000 | 521.88 → 632.01 | 34.0 → 43.0 | 49.3 → 78.7 | 47.75 → 36.17 | 3 |
| 10000 | 676.3 → 957.18 | 61.5 → 62.2 | 114.9 → 89.7 | 229.35 → 141.89 | 245 |
| 100000 | 513.32 → 938.78 | 85.1 → 58.5 | 171.3 → 69.7 | 1133.2 → 882.01 | 310 |

### Son kontrol — sıralı karşılaştırma

Yukarıdaki ölçümde regresyon testleriyle örtüşen 1 bin olaylık panel gecikmesi arttı. Bu nedenle son kıyasta başka test işi çalıştırılmadı. Her boyutta üç eşleştirilmiş tur, sırasıyla V10/V11, V11/V10, V10/V11. 1 ve 10 binde sıfırdan kurulum ve tam alım tekrarlandı. 100 binde yukarıdaki üçer alımın süreleri korundu. Altı veritabanının her biri aynı ayarlarla yeniden açıldı ve yalnız panel tekrar ölçüldü. Önceki tabloda olduğu gibi ilk istek ısınma içindir. Bu ikinci tablo teslim değerlerini gösterir.

| Olay | Olay/sn V10 → V11 | p50 ms | p95 ms | Özet ms | Alarm |
|---:|---:|---:|---:|---:|---:|
| 1000 | 489.28 → 606.58 | 37.5 → 30.8 | 89.8 → 49.4 | 59.3 → 44.01 | 3 |
| 10000 | 640.06 → 994.44 | 66.0 → 62.2 | 169.4 → 83.7 | 255.59 → 155.18 | 245 |
| 100000 | 513.32 → 938.78 | 77.6 → 46.4 | 120.1 → 58.6 | 1133.2 → 882.01 | 310 |

- Son kodla PostgreSQL etkin tam regresyon 202/202, sıfır atlama. Özgün 199 test ve üç yeni test. Starlette TestClient için tek kullanımdan kaldırma uyarısı. Ruff denetimi ve biçim kontrolü geçti. Her V11 koşusunda ham olay sayısı, tamamlanan işler, saatlik olay ve IP toplamı, 24 saat ve 7 gün karşılaştırması ile denetim zinciri kontrol edildi. Alarm sayıları aynı kaldı.
- Compose 2.35.1 ana yapılandırmayı ve izleme profiliyle CA birleşimini doğruladı. Docker soketine erişim engellendi. Servis başlatma, sağlık ve konteyner yükseltme testi yapılmadı. Paket, geçmiş içermeyen V10 ZIP'inden yeni bir Git tabanı oluşturularak hazırlandı.
- Açık işler mevcut sorgu planının istatistiklere duyarlı olması, kısmi saatteki ham okumalar, tekil kaynak ve varlık gruplama maliyeti, yüksek hacimli hesapların geçmiş penceresi. Panel önbelleği eklenmedi. İzin ve veri değişikliklerini güvenle geçersiz kılan bir önbellek için ölçülmüş ek kazanç yok. Tarayıcı süresi ölçülmedi, arayüz değiştirilmedi. Sonraki adım gerçek Compose ortamında çok kurumlu eşzamanlı trafik, sorgu planları ve p95 testi.

## Oturum: 20 Aralık 2026 · Sürüm 10.0.0 (son durum)

### Kontrol noktası 3 (Öncelik 3–4) ve teslim
- İnceleme masası (geçiş 014): kanıta dayalı varlık ilişki grafiği, devir özeti (JSON/Markdown), olay sonrası inceleme (son hali değiştirilemez).
- Kanıt deposu: SHA-256, indirmede doğrulama, uygulama rolü içerik/hash sütunlarını güncelleyemez (PG testi), erişim geçmişi, manifest, yumuşak silme; dosyalar her zaman `octet-stream` ek olarak sunulur.
- Yönetişim: görevler ayrılığı (varsayılan kapalı, geriye uyum), onay süresi (süre dolunca çalıştırma başarısız + yeniden deneme yeni onay bekler), onay kutusu, playbook sürümleri, gözden geçirme takvimi, günlük zamanlanmış denetim zinciri doğrulaması + geçmiş + bozuk zincirde kritik bildirim.
- Uyum çalışma alanı: kontrol başına sahip/durum/tarih/not/kanıt referansı, iyileştirme görevleri, CSV (formül nötrleme) ve Markdown dışa aktarma, KVKK/GDPR eşlemeleri.
- Arayüz: yukarıdakiler + korelasyon ayarları/kalite/bastırmalar, bağlayıcı kataloğu ve toplu iş hata raporu, doğrulama geçmişi; yapılandırılmış TR/EN anahtarları. Playwright ile TR ve EN uçtan uca, konsol hatası 0.
- Güvenlik incelemesi: `docs/SECURITY_REVIEW.md` (OWASP eşlemesi), `test_v10_security_review.py` (yanıtlarda gizli veri yok, CSRF/Origin, başlıklar).
- Belgeler: IDENTITY, PERMISSIONS (koddan üretildi), OBSERVABILITY, SECURITY_REVIEW, OPERATIONS/API/THREAT_MODEL/README/CHANGELOG/SECURITY güncellendi; `scripts/start.sh`, `scripts/diagnose.sh`.

### Doğrulama
- `pytest` (PostgreSQL ile): **199 geçti**, 0 atlandı/başarısız. V9.1'in 132 testi değiştirilmeden geçiyor (yalnız import sırası ve fixture'a yeni şema kurulumu eklendi).
- Ruff temiz; `tsc` ve `vite build` geçti; `pip-audit` ve `npm audit --omit=dev`: bilinen açık yok.
- Docker Compose (bu ortamda, `compose.ca.yaml` ile CA BuildKit gizli verisi): temiz kurulum 001→014, 6 servis sağlıklı; MFA kurulum + iki adımlı giriş, imzalı alım (202) + yeniden oynatma (409), 7 bağlayıcı örneği işlendi, rollup kaynağı, metrik belirteci, 2 worker'a ölçekleme, `stop` ile düzgün kapanma (1 sn), `--profile monitoring`: Prometheus hedefi "up", 9 kural sağlıklı, Grafana panosu ve veri kaynağı yüklendi. Test yığını ve birimleri sonra kaldırıldı.
- Yükseltme 010→014 yerel PostgreSQL 16 veritabanında (`shield`) Alembic ile uygulandı; Compose içinde V9.1 birimlerinden yükseltme ayrıca denenmedi.
- Performans: `docs/PERFORMANCE.md` (V10 bölümü) ve `docs/performance-v10-2026-12-20.json`.

### Kısmi / yapılmayan
- OIDC/SSO, WebAuthn, özel roller ve ayrıntılı izinler.
- STIX içe/dışa aktarma ve tehdit istihbaratı yaşam döngüsü genişletmesi (V9 istihbaratı olduğu gibi).
- İmzalı kontrol noktaları ve dış değişmez depolama (belgelenmiş sınırlama).
- Eski ekranlar hâlâ sözlük tabanlı çeviride; arka uç hata mesajlarının çoğu Türkçe.
- Felaket kurtarma için yeni bir yıkıcı test yapılmadı (V9 `scripts/backup.sh` geçici veritabanında geri yükleme doğrulaması geçerli).
- Advisory lock'un yarışı önlediği testle kanıtlanmadı (eşzamanlı test kilitsiz de geçti).

### Devam etmek için
1. `cd backend && CS_PG_URL=... python -m pytest -q` (199 geçmeli).
2. Sürüm adayı denetimi: bağımsız güvenlik incelemesi, gerçek ürün loglarıyla bağlayıcı doğrulaması, çok API kopyasıyla yük testi.

## Oturum: 20 Aralık 2026 · Sürüm 10 (geliştirme)

### Kontrol noktası 1 (Öncelik 1)
- Kimlik: TOTP MFA (pyotp), şifreli TOTP anahtarı (Fernet, `CS_DATA_KEY`/`/keys/data_key`), SHA-256 kurtarma kodları, iki adımlı giriş, tekrar oynatma koruması, yakın zamanda doğrulama (10 dk) gerektiren hassas işlemler, kurum MFA zorunluluğu, oturum listesi ve kapatma, kurum oturum politikası, yeni adresten giriş bildirimi. `app.maintenance mfa-reset`, `revoke-sessions`. Geçiş 011.
- Yalıtım denetimi: org_id taşıyan her tablo için FORCE RLS + politika yapısal testi (istisnalar gerekçeli), havuz bağlamı sıfırlama testi, kimlik uç noktalarında kurumlar arası testler.
- Kuyruk: kira ile atomik sahiplenme (SKIP LOCKED), kira yenileme (heartbeat), süresi dolan kiranın kurtarılması, üstel bekleme, ölü mektup + neden, kira kaybında geri alma, kurum başına advisory lock, SIGTERM ile düzgün kapanma, kuyruk sınırı (503 + Retry-After), `/api/queue`.
- Arayüz: Ayarlar → Güvenlik (MFA, oturumlar, kurum politikası), yeniden doğrulama penceresi, MFA giriş adımı, Sistem → İşleme kuyruğu. Yeni ekranlar `t()` anahtarlarıyla (TR/EN).
- Testler: 153 geçti (PG ile). Tarayıcı: MFA kurulumu, MFA ile giriş, yeniden doğrulama ve tekrar deneme, 2 worker görünümü; konsol hatası yok.
- Not: Advisory lock ihtiyat amaçlıdır; eşzamanlı test kilit olmadan da 3 denemede geçti, yani yarışı göstermiyor.

### Kontrol noktası 2 (Öncelik 2)
- SOC rollup tabloları (geçiş 012): saatlik olay/IP/varlık özetleri, olay eklemeyle aynı işlemde güncellenir; tazelik `rollup_state.events == count(*)`, değilse ham sorgu. Saklama sonrası yeniden kurulum, `app.maintenance rollup-rebuild`, `/api/rollups` (+ ham ile karşılaştırma). A/B 100k olay: p95 V9.1 321,6/331,0 ms → V10 166,9/179,8 ms (aynı makine).
- Hata düzeltmesi: 012 geri doldurması superuser ile RLS'yi atladığı için tüm kurumları son kuruma sayıyordu; açık `org_id` filtresi + regresyon testi.
- Korelasyon V4 (geçiş 013): çok aşamalı, çoklu hesap, risk artışı, yönetici etkinliği, kaynaklar arası, yinelenen etkinlik, taban çizgisi sapması. Varsayılan kapalı (`settings.correlations` NULL). Kanıt bağlantılı, tekilleştirmeli; bastırma tablosu; `/api/rules/quality` (analist geri bildirimi "gerçek doğru" sayılmaz).
- Bağlayıcılar: auditd, güvenlik duvarı (UFW/iptables), VPN (OpenVPN), AWS CloudTrail, GCP denetim, uygulama kimlik doğrulama JSON, Apache. `samples/connectors/` (yalnız RFC 5737/3849 adresleri), saat kayması sınırı (bağlayıcı türlerinde; yerleşikler `CS_STRICT_TIME=1` ile), `/api/connectors`, `/api/batches/{id}/errors` (satır no + neden, içerik yok), isteğe bağlı HMAC imzalı alım + tekrar oynatma engeli.
- Testler: 185 geçti (PG ile), ruff temiz, tsc + vite build geçti.
- Gözlemlenebilirlik: Redis'te paylaşılan HTTP sayaçları/histogram (çok API süreci), heartbeat'ten toplanan worker sayaçları, kuyruk/alım/dedektör/rollup göstergeleri, Prometheus belirteci (`metrics_token`), `--profile monitoring` (Prometheus + Grafana, promtool ile doğrulandı), docs/OBSERVABILITY.md (eşikler, runbook).

### Sonraki adımlar
1. Öncelik 3: inceleme masası, playbook onay kutusu, kanıt deposu, uyum çalışma alanı.
2. `cd backend && CS_PG_URL=... python -m pytest -q` (185 geçmeli).

## Oturum: 20 Aralık 2026 · Sürüm 9.1.0 (kalan maddeler)

### Tamamlananlar
- Denetim hash zinciri (geçiş 010; kurum başına zincir, saklama yalnız baştan siler). PG testi: eşzamanlı ekleme, kurcalama, aradan silme tespiti.
- SOC paneli sorgusu hızlandırıldı. Aynı ortamda A/B, 100k olay, 15 istek × 2 tur: eski p95 497/475 ms, yeni 270/246 ms. Rollup tabloları yapılmadı.
- Playbook düzenleyici, CSV varlık içe aktarma, SLA/iş yükü kartları, İngilizce arayüz (sözlük tabanlı).

### Doğrulama
- `pytest` (PG ile): 132 geçti. Ruff temiz. `tsc` ve `vite build` geçti.
- Tarayıcıda (Playwright, yerel yığın): playbook kaydetme, CSV içe aktarma, zincir doğrulama, İngilizce/Türkçe geçişi; konsol hatası yok.
- Yerel PG 16 veritabanına 009→010 uygulandı; `audit-verify` tüm zincirleri sağlam buldu.
- İkinci benchmark (docs/performance-2026-12-20b.json) ortam daha yavaşken alındı; ayrıntı docs/PERFORMANCE.md.

### Kısmi / yapılmayan
- Rollup tabloları, MFA/OIDC, çok worker testi, dış WORM depolama.
- İngilizce çeviri sözlükte olmayan metinleri ve sunucu mesajlarını Türkçe bırakır.
- 010 geçişi tam Compose yığınında ayrıca çalıştırılmadı (yerel PG 16 ve PG testleri ile doğrulandı).

### Devam etmek için
1. `cd backend && CS_PG_URL=... python -m pytest -q` (132 geçmeli).
2. Sonraki öncelikler: rollup tabloları, MFA/OIDC, çok worker testi.

## Oturum: 20 Aralık 2026 · Sürüm 9.0.0 (kurumlar, SOC iş akışları)

Kullanıcı isteğiyle mevcut noktada kaydedildi ve paketlendi ("geldiğin yere kadar").

### Başlangıç
V8 (`3f10a5a`): 101 test geçiyordu, ruff temiz, arayüz derleniyordu.

### Tamamlanan (commit sırasıyla)
1. Kurumlar + PostgreSQL RLS (`FORCE`, `cs_org()`, bağlamsız = 0 satır), üyelikler, kurum değiştirme, kaynaklar/anahtar döndürme, webhook/CSV/syslog, denetim arama/dışa aktarma. Geçiş 009 (yalnız ekleme).
2. Varlık envanteri, tehdit avı (parametreli), bildirimsel özel kurallar (sürüm/geri alma/test), ML'siz davranış analitiği.
3. Vaka çalışma alanı, SLA, birleştirme/yükseltme, playbook'lar, bildirimler (varsayılan kapalı, SSRF korumalı).
4. Arayüz: kenar çubuğu, açık/koyu tema, genel arama, kurum seçici, yeni ekranlar, başarısız parti yeniden deneme düğmesi.
5. Hata düzeltmesi: yeniden denenen partide yinelenen olay → idempotent işleme (+ test).
6. Güvenlik: kurum değişiminde oturum anahtarı yenileme (+ PG testi, 009'da `UPDATE (digest)` yetkisi), denetim önce/sonra maskeleme (+ test).
7. `scripts/backup.sh` (geçici DB'de geri yükleme doğrulaması, yerelde denendi: tüm satır sayıları eşit), `app.maintenance audit-retention` (varsayılan kuru çalıştırma), kontrol eşlemesi (`/api/compliance`).
8. `app.demo` (ayrı DEMO kurumu, RFC 5737, var olanı değiştirmez; + PG testi), `scripts/benchmark.py`.
9. Docker: `compose.ca.yaml` ile CA BuildKit gizli verisi (TLS doğrulaması açık). Tam yığın bu ortamda derlendi ve çalıştı; tüm servisler sağlıklı; uçtan uca test geçti (alımdan panele 2,3 sn). nginx 502 (api yeniden oluşturulunca) düzeltildi; webhook gövde sınırı 1 MiB.
10. `dump.rdb` git takibinden çıkarıldı (yerel dosya duruyor). CI: PostgreSQL servisi + `CS_PG_URL`, pip-audit, npm audit.
11. Belgeler: README (V9), CHANGELOG, SECURITY, CONTRIBUTING, docs/THREAT_MODEL, docs/COMPLIANCE, docs/PERFORMANCE (+ ham JSON), docs/API ekleri, ekran görüntüleri.

### Testler
- Önce: 101 geçti. Sonra: **130 geçti** (PostgreSQL ile; 101 mevcut + 18 V9 SQLite + 11 PG yalıtım). `CS_PG_URL` olmadan PG testleri atlanır.
- Ruff check/format temiz. `tsc --noEmit` ve `vite build` geçti. pip-audit: bilinen açık yok. npm audit: 0.

### Ölçülen performans (4 vCPU, PG 16, tek süreç)
1k / 10k / 100k olay: işleme 0,9 / 11,6 / 161 sn (1099 / 861 / 620 olay/sn). SOC paneli p95: 49 / 77 / 448 ms. Diğer uç noktalar p95 < 76 ms. Ayrıntı: docs/PERFORMANCE.md.

### Kısmi / yapılmayan
- Denetim kaydı hash zinciri yok (yalnız ekleme-yalnız yetki).
- SOC paneli için rollup tabloları yok (100k'da ~450 ms).
- Arayüzde İngilizce yalnız menü düzeyinde; içerik Türkçe.
- Playbook düzenleme arayüzü yok (API ile `POST /api/playbooks`); varlık toplu içe aktarma yok.
- Panelde SLA/analist iş yükü kartları eklenmedi (veri `/api/sla` ile mevcut).

### Devam etmek için
1. `cd backend && CS_PG_URL=... python -m pytest -q` (130 geçmeli).
2. V10 öncelikleri: denetim hash zinciri, panel rollup tabloları, MFA/OIDC, playbook düzenleyici, tam i18n, çok worker testi.

## Oturum: 20 Aralık 2026 · Kurumsal platform yükseltmesi (sürüm 8.0.0)

### Başlangıç durumu (baseline)

- **Kaynak:** CyberShield-7.zip (aşama 6 sonu). Arşivde git deposu yoktu. Çalışma kopyasında `git init` yapılıp `baseline` commit'i alındı.
- **Backend:** pytest **42/42 geçti** (Python 3.12, SQLite + fakeredis). Ruff check ve format --check geçti.
- **Frontend:** `npm ci && npm run build` geçti.

### Durum

- [x] Parti 1–4 (backend): şema 008, tespit motoru, risk v3, korelasyon, vaka API, istihbarat, otomatik yanıt, gözlemlenebilirlik, SOC özeti, raporlar.
- [x] Parti 5 (arayüz): SOC paneli, Vakalar, Tehditler, İstihbarat, Yanıt, Raporlar, Sistem, Ayarlar. Koyu tema. Gerçek tarayıcıda sayfa sayfa denetlendi.
- [x] Parti 6: Compose ve nginx sıkılaştırma, konteyner sağlık denetimleri, bağımlılık taraması ve FastAPI/Starlette güvenlik yükseltmesi, .gitignore, README ve docs/, uçtan uca senaryo.

### Son doğrulama sonuçları (20 Aralık 2026)

| Kontrol | Sonuç |
|---|---|
| `pytest -q` (backend) | **101/101 geçti**: 42 mevcut + 59 yeni (`tests/test_enterprise.py`). 1 uyarı: Starlette TestClient'ın httpx kullanımını kullanımdan kaldırma uyarısı. |
| `ruff check .` / `ruff format --check .` | Temiz |
| `npm run build` (tsc + vite) | Geçti. CSS 16.9 kB, JS 277 kB (gzip 84 kB). |
| `npm audit` | 0 açık |
| `pip-audit -r requirements.txt` | FastAPI 0.168.3 / Starlette 1.11.2 yükseltmesinden sonra **bilinen açık yok**. Yükseltme öncesinde Starlette 0.46.2 için 7 kayıt vardı (PYSEC-2026-161, -248, -249, -1941, -1942, -2280, -2281). |
| PostgreSQL 16 + Redis 7 yükseltme testi (`/tmp/scripts/pg_e2e.sh`) | Geçti. Baseline kodla 001→007 kurulum ve sentetik veri, ardından yeni kodla 008. Mevcut vakalar ve geçmiş korundu. Yeni uçlar `shield` rolüyle çalıştı. audit_log DELETE ve incident_history UPDATE 42501 ile reddedildi. Test, framework yükseltmesinden sonra tekrarlandı. |
| `backend/tests/compose_check.py` (yerel yığına uyarlanmış) | Geçti: yetkiler, oturum, denetim kaydı, oturum iptali. |
| `tests/e2e/live.mjs` (yerel yığın, sistem Chrome'u) | Geçti: 9 menü bağlantısı tek satırda (1440 px). Sentetik SSH kayıtları alındı; "Kaba kuvvet · 1" ve vaka bağlantısı canlı panelde göründü (tek çalıştırmada 2,3 sn; bu bir performans ölçümü değildir). |
| `docker compose config` | Geçti |
| nginx yapılandırması (`nginx -t`, nginx:alpine) | Geçti. Güvenlik başlıkları curl ile doğrulandı. |
| `docker compose up --build` | **Bu ortamda doğrulanamadı.** İmaj derlemesindeki pip adımı, ortamın TLS vekili nedeniyle `CERTIFICATE_VERIFY_FAILED` hatası veriyor. Baseline'da da aynı hata alındı. Bu nedenle tam Compose yığını yerine aynı bileşenler yerel süreç olarak çalıştırıldı: PG16, Redis, uvicorn, worker, insights ve üretim nginx.conf'u ile nginx:alpine. |

"Yerel yığın" şu düzeni ifade eder: PG16 (`/tmp/pgdata`), redis-server, uvicorn, `app.worker` ve `app.analysis_worker` süreçleri, ayrıca `frontend/nginx.conf` dosyasının `api:8000` → `127.0.0.1:8000` olarak uyarlanmış kopyasıyla çalışan nginx:alpine konteyneri. Tüm test verileri sentetiktir.

### Bu oturumda eklenen / değişen dosyalar

**Backend, yeni dosyalar:**

- `app/catalog.py`: kural kataloğu, MITRE eşlemesi, öneriler, yaşam döngüsü geçişleri.
- `app/schema_v8.py` ve `migrations/versions/008.py`: şema 008.
- `app/engine.py`: yeni dedektörler, alarm yazıcı, korelasyon.
- `app/risk.py`: risk modeli v3.
- `app/incidents.py`, `app/intel.py`, `app/response.py`, `app/soc.py`.
- `app/observability.py`, `app/pdf.py`, `app/util.py`.
- `app/healthcheck.py`: konteyner heartbeat denetimi.
- `tests/test_enterprise.py`.

**Backend, değişen dosyalar:**

- `app/main.py`: rol politikası tablosu, istek kimliği, metrikler, JSON log, alarm filtreleri, parola kuralı, ORIGIN doğrulama, TRUST_PROXY.
- `app/detection.py`: yeni eşik alanları, izin listesi.
- `app/worker.py`, `app/analysis_worker.py`: heartbeat, geri çekilmeli döngü, REDIS_HOST.
- `app/insights.py`: anomali alarmları.
- `app/logs.py`: Idempotency-Key.
- `app/operations.py`: vaka uçları taşındı; bildirimler eklendi; WebSocket IP'si artık TRUST_PROXY ayarına uyuyor.
- `app/reports.py`: özet raporları; anomali bulguları IP-saat kümelerine gruplandı.
- `requirements.txt`: fastapi 0.168.3, starlette 1.11.2.
- `tests/test_access.py`: yalnızca fixture'a 008 kurulumu eklendi.

**Frontend:**

- Yeni: `src/api.ts`, `ui.tsx`, `Soc.tsx`, `Incidents.tsx`, `Threats.tsx`, `Intel.tsx`, `Response.tsx`, `Reports.tsx`, `System.tsx`.
- Yeniden yazıldı: `main.tsx`, `style.css`, `Operations.tsx`.
- `nginx.conf`: server_tokens off; Referrer-Policy, X-Frame-Options, Permissions-Policy ve COOP başlıkları.

**Kök dizin:**

- `compose.yaml`: restart, no-new-privileges, cap_drop ve worker/insights/web sağlık denetimleri, yeni ortam değişkenleri.
- `.env.example`, `.gitignore`, `.github/workflows/ci.yml` (docs eklendi).
- `tests/e2e/live.mjs`: menü sayısı 6 → 9.
- `README.md`, `docs/ARCHITECTURE.md`, `docs/DETECTIONS.md`, `docs/API.md`, `docs/OPERATIONS.md`.

### Kararlar

- Vaka kimliği, birincil alarm kimliğidir (mevcut model korundu). Manuel vaka, `manual_report` kurallı bir alarm satırı oluşturur. Bu satır alarm akışında gösterilmez.
- `score` (kural puanı, mevcut testlerle sabit) ve `risk_score` (bağlamsal risk v3) ayrı alanlardır. Vaka listesi kayıtlı en yüksek riski gösterir. Vaka ayrıntısı, en yüksek riskli alarmın güncellik düşüşü uygulanmış dökümünü gösterir.
- Korelasyon yalnızca yeni alarmlar için çalışır. 008 öncesi alarmlar geriye dönük birleştirilmez.
- Dry-run varsayılan olarak açıktır. IP kısıtlaması ve hesap koruma her zaman Admin onayı ister. Dış sistemlerde hiçbir değişiklik yapılmaz. Kısıtlamalar yalnızca `/api/response/blocklist` listesine yazılır.
- Referrer-Policy için `no-referrer` yerine `same-origin` seçildi. `no-referrer`, aynı kaynaklı POST isteklerinde tarayıcının `Origin: null` göndermesine yol açar ve CSRF Origin denetimini bozar.
- nginx ile db/redis konteynerlerinde `cap_drop: ALL` kullanılmadı, çünkü bu resmi imajlar kullanıcı değiştirmek için yeteneklere ihtiyaç duyar. Yalnızca `no-new-privileges` uygulandı.

### Çözülmemiş konular

1. Tam `docker compose up --build` ve `tests/e2e/run.sh` bu ortamda çalıştırılamadı (TLS vekili). Normal bir makinede veya CI'da çalıştırılmalı.
2. `dump.rdb` (Redis anlık görüntüsü), baseline arşivinde depoya eklenmiş durumda. Dosya `.gitignore`'a eklendi ama izlenmeye devam ediyor. Kaldırmak için `git rm --cached dump.rdb` önerilir. Silme işlemi bu oturumda yapılmadı.
3. Starlette TestClient httpx kullanımdan kaldırma uyarısı: ileride `httpx2` paketine geçilebilir. Şu an testleri etkilemiyor.
4. Başarısız partiyi yeniden deneme için yalnızca API uç noktası var, arayüz düğmesi yok.
5. Metrikler süreç içinde tutuluyor. Çok kopyalı API'de toplanmaz.
6. Yük testi yapılmadı. Performans iddiası yoktur.

### Sonraki adımlar (kesin)

1. Normal ağ erişimi olan bir makinede `bash tests/e2e/run.sh` çalıştırın. Bu komut Compose derlemesini, PG yetkilerini ve canlı paneli doğrular.
2. Mevcut 007 kurulumunda yedek aldıktan sonra 008 yükseltmesini README'deki adımlarla deneyin.
3. `git rm --cached dump.rdb` (isteğe bağlı) ve depoyu GitHub'a gönderme. Gönderme işlemi kullanıcı onayı gerektirir ve bu oturumda yapılmadı.
4. Logs & Events sayfasına başarısız parti için "yeniden dene" düğmesi ekleyin (`POST /api/batches/{id}/retry`).
5. Gerçek trafikle eşik ayarı yapın. Gerekirse kural birim testleri için sentetik senaryo kütüphanesi oluşturun.

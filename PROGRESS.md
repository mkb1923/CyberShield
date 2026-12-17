# CyberShield | Proje günlüğü

**Durum** · B kodu ayrı kopyada. Docker kabulü ve canlı yükseltme bekliyor.

**Doğrulama** • Kullanıcı önceki sürümün Docker’da çalıştığını ve saldırı senaryosunu tespit ettiğini bildirdi. Bu sürüm için yerel test kapsamı en altta.
## Önerilen mimari

İlk kurulum tek şirket için. Docker Compose ile web, API, worker, PostgreSQL ve Redis çalışır. Tek seferlik migration işi şemayı hazırlar. İlk açılışta yerel sırlar otomatik üretilip kalıcı birimde saklanır. İlk yönetici yerel kurulum komutuyla oluşturulur.

- React + TypeScript arayüzü ve FastAPI aynı kök adreste bir ters vekil üzerinden sunulur. REST başlangıç verisini sağlar. Yetkilendirilmiş WebSocket değişiklikleri bildirir. Bağlantı yenilenince istemci güncel veriyi tekrar çeker.
- API, boyut ve hız sınırı uyguladığı dosya ve API girdilerini parçalara ayırır. Ham kayıt ile iş kuyruğu girdisini aynı PostgreSQL işleminde yazar. İstemciye alım kimliği döner. Hatalı satırlar gerekçesiyle ayrılır.
- Aynı Python kod tabanından çalışan ayrı worker bekleyen işleri kilitleyerek alır. Kaynağa göre ayrıştırır, UTC ortak şemaya dönüştürür ve kaydeder. Başarısız işler sınırlı sayıda yeniden denenir. Benzersiz anahtarlar tekrar işlemede çift alarmı önler.
- Kurallar olay zamanında kayan pencere kullanır. Geç gelen kayıtlar ilgili pencereleri yeniden değerlendirir. Başlangıçta IP veya hesap başına 5 dakikada 10 başarısız giriş izlenir. Password spraying için aynı IP'den farklı hesap sayısı ayrıca ölçülür. Eşikler ve pencereler sürümlü, doğrulanan JSON ile yönetilir. Serbest SQL veya çalıştırılabilir ifade kabul edilmez.
- Alarm, risk bileşenleri, ilişkili vaka ve bildirim kaydı tek işlemde saklanır. Aynı kural ve gruptaki tekrarlı eşleşmeler açık vakada toplanır. Redis canlı bildirim dağıtımı ve hız sınırı için kullanılır. Kalıcı kayıtların kaynağı PostgreSQL'dir.
- Pandas ve Scikit-learn ile saat, hacim ve konum özelliklerinden Isolation Forest modeli eğitilir. Her bulguda geçmiş dağılımdan sapmalar gösterilir. Yetersiz veride model bekler. IP sağlayıcısı değiştirilebilir. Anahtarsız kullanımda yerel geçmiş çalışır, bilinmeyen konum ve itibar boş kalır. Dış sorgular kural tespitini bekletmez.

## PostgreSQL şema taslağı

Ana kimlikler UUID, zamanlar timestamptz, IP alanları inet. Bağlantı tablolarında birleşik benzersiz anahtarlar kullanılır. Şema Alembic ile sürümlenir.

| Tablolar | Temel alan ve ilişkiler |
|---|---|
| users, sessions, ingestion_keys | Benzersiz kullanıcı adı, Argon2id özeti, rol, etkinlik. Kullanıcıya bağlı kısa ömürlü oturumlar ve yalnız log yazabilen kaynak anahtarları için özet, süre ve iptal zamanı |
| sources, ingestion_batches, raw_logs | Kaynak türü, saat dilimi, alım durumu ve sayaçlar. Ham metin, satır no, alınma zamanı ve ayrıştırma hatası. Parti ve satır birlikte benzersiz |
| events | Tekil raw_log_id, occurred_at, source_id, src_ip, account, host, action, outcome, attributes JSONB. Zaman, IP + zaman ve hesap + zaman indeksleri |
| rules, rule_versions, alerts, alert_events | Kural sürümü, koşullar, grup anahtarı, pencere, ilk ve son eşleşme, durum, puan ve gerekçe. Alarm ile kanıt kayıtları çoktan çoğa |
| incidents, incident_alerts, incident_history | Durum, sorumlu kullanıcı, bağlı alarmlar. Notlar, atamalar ve durum geçişleri zaman ve aktörle saklanır |
| ip_intel, model_runs, anomalies | IP, sağlayıcı, konum, itibar ve geçerlilik süresi. Model sürümü, eğitim aralığı, olay bağlantısı, skor ve açıklama |
| jobs, notifications | İş türü, tekrar önleme anahtarı, deneme sayısı, sonraki deneme zamanı. Kullanıcı, vaka, teslim ve okunma zamanı |
| audit_log | Aktör, zaman, istek kimliği, işlem, hedef, sonuç ve istemci IP'si. Uygulama rolü yalnız ekleyebilir ve yetkili sorgu yapabilir. Tablo sahibi ayrı, değiştirme ve silme uçları yok |

Önerilen risk puanı = kural ağırlığı (0–80, kritik kurallarda en az 75) + eşik aşımı (0–10) + IP itibarı riski (0–10) + anomali katkısı (0–10). Toplam 100 ile sınırlanır. Eksik sinyal 0 katkı verir ve bilinmiyor olarak gösterilir. Düşük 0–24, Orta 25–49, Yüksek 50–74, Kritik 75–100. Hesaplama sürümü ve katkılar alarmda tutulur.

## Erişim ve arayüz

- FastAPI her uçta ve canlı bağlantıda yetki denetler. Viewer salt okur, Analyst inceleme ve vaka yönetimi yapar, Admin tüm işlevlere erişir. Okuma, dışa aktarma, oturum ve reddedilen işlemler de sırlar kaydedilmeden denetlenir.
- HttpOnly, SameSite oturum çerezi, üretimde Secure ve TLS, CSRF koruması, parametrik sorgular, metin olarak log gösterimi ve CSV formül koruması uygulanır.
- Üst menü Dashboard, Logs & Events, Threats, Incidents, Reports, Settings. 1440 px görünümde dört filtre kartı, açılır alarm tablosu, üç özet sütunu ve zaman grafiği sırasıyla yer alır. Harita, halka grafik ve riskli IP listesi altta, küçük trendler kartlarda gösterilir. Tablette sütunlar azalır. Kritik kırmızı, Yüksek turuncu, Orta amber, Düşük yeşil ve daima yazılı etiket. Her bileşenin yüklenme, boş ve hata görünümü olur.

## Önerilen dizinler

- compose.yaml, .env.example, README.md, PROGRESS.md
- backend/app/ — api, auth, audit, db, ingestion, parsers, detection, risk, incidents, realtime, intelligence, anomalies, reports, worker
- backend/migrations/ ve backend/tests/ — Alembic ve Pytest
- frontend/src/ — components, features, api, styles
- infra/ — Docker ve ters vekil ayarları
- scripts/ — yerel kurulum ve sentetik log senaryoları
- tests/e2e/ — Playwright
- .github/workflows/ — GitHub Actions
- docs/ — işletim, şema ve risk formülü

## Aşamalar

1. İskelet, Docker Compose, giriş, roller ve audit log
2. Linux auth.log, Nginx access, Windows Security JSON ve genel JSON alımı, arama, filtreler, ham ve ayrıştırılmış görünümler
3. Kurallar, brute force, password spraying ve risk puanı
4. Dashboard, WebSocket, vaka yönetimi ve uygulama içi bildirimler
5. Anomali, IP Intelligence ve tarih aralıklı PDF/CSV raporları
6. CI/CD, uçtan uca testler ve dokümantasyon

Kabul testi temiz kurulumda docker compose up ile başlatmayı, sentetik log gönderen betikle eşik oluşturan kaydın kabulünden panelde alarm görünmesine kadar en fazla 10 saniyeyi ve CI sonuçlarını doğrular. Sabit ekran verisi kullanılmaz.

## Onaylanan değişiklikler
1. Kritik kurallar ek sinyal olmadan en az 75 alır. Yukarıdaki formül güncellendi.
2. Aşama 3 içinde tekrarlı başarısız girişleri aynı IP veya hesapta başarılı giriş izlerse Kritik alarm üret.
3. Aşama 2 içinde yıl içermeyen auth.log için kaynak saat dilimi ve referans tarih ile Aralık/Ocak geçişini çöz ve test et.
4. Aşama 1 içinde saklama ayarını ekle (90 gün). Aşama 2 içinde ham ve normalize loglara süreli temizleme uygula. Audit kapsam dışı.
5. Aşama 1 içinde GitHub Actions lint ve test kur.
6. Aşama 1 içinde Admin kullanıcı ve rol yönetimini ekle.


## Aşama 1 • 17 Aralık 2026

- Compose, PostgreSQL ve Alembic 001, Redis, FastAPI, React + TypeScript, Nginx ve GitHub Actions eklendi. Kurulum README.md içinde. İlk yönetici yerel bootstrap komutuyla oluşturulur.
- Argon2id, 15 dakikalık özetlenmiş opak oturum, CSRF ve hız sınırı, yöneticiye özel kullanıcı/rol yönetimi, son yönetici koruması, parola değişikliği, oturum iptali, audit listesi ve 90 günlük saklama ayarı hazır. Analyst ve Viewer yalnız kendi oturumuna erişir. Kullanıcı silme yerine hesap kapatma uygulandı.
- Yerel sonuçlar: Pytest 5/5 geçti (SQLite + fakeredis, bir AnyIO kullanımdan kaldırma uyarısı). Ruff lint ve biçim, TypeScript ve Vite üretim derlemesi geçti. İki YAML dosyası Prettier ile ayrıştırıldı.
- Docker CLI bulunamadı. Compose çalıştırma, gerçek PostgreSQL rol izinleri, Redis ve Nginx üzerinden oturum testi yerelde doğrulanamadı. Bu kontroller .github/workflows/ci.yml içinde tanımlı. Uzak GitHub Actions çalıştırılmadı. Tarayıcı E2E testleri aşama 6 kapsamında.
- Aşama 2 başlamadı. Log tabloları, worker ve süreli temizleme o aşamada. Audit silinmeyecek.

## Aşama 1 düzeltmeleri • 17 Aralık 2026

- Redis aynı IP için 60 saniyede en fazla bir 429 ve bir girişsiz 401 özetine izin verir. İlk olayda özet yazılır. Parolası denetlenip reddedilen her giriş ayrı kaydedilir.
- Görünür sekmedeki gerçek klavye, işaretçi, kaydırma ve dokunma olayları en sık 30 saniyede bir CSRF korumalı POST /api/activity çağrısı gönderir. Oturum son bildirimin ardından 15 dakika, girişten itibaren en fazla 8 saat geçerlidir. /api/me süreyi uzatmaz. Eski oturumlar mevcut sürelerinde sona erer. Alembic 002, shield rolüne yalnız sessions.expires için güncelleme izni ekler.
- IP sınırına ek olarak büyük/küçük harf ayrımı olmadan hesap başına 60 saniyede 10 giriş denemesi kabul edilir. Reddedilen istekler pencereyi uzatmaz. Hesabın etkinlik durumu değişmez.
- Düzenleme başlığı “Hesabı düzenle” oldu.
- Yerel doğrulamada Pytest 11/11 geçti (SQLite ve fakeredis, bir AnyIO uyarısı). Altı yeni test özetleri, başarısız girişleri, hesap sınırını, yoklamayı, oturum yenilemesini, 8 saat sınırını ve başlık metnini kapsıyor. Başlık kaynak kod üzerinden kontrol edildi. Ruff lint ve biçim, TypeScript ve Vite üretim derlemesi geçti.
- Docker CLI bulunmadığından Compose ve gerçek PostgreSQL/Redis doğrulaması bekliyor. Tarayıcı E2E ve uzak CI çalıştırılmadı. Aşama 2 başlamadı.


## Audit düzeltmeleri ve aşama 2 • 17 Aralık 2026

- Önce iki regresyon testi eklendi. İkisi de eski kodda başarısız oldu. Düzeltmeden sonra 13/13 geçti. Oturumsuz 403 için her IP ve durum koduna ayrı 60 saniyelik Redis penceresi uygulanıyor. Oturumlu yetki retleri ayrı kaydediliyor. Başarılı GET /api/me ve POST /api/activity audit dışında. Hatalarda mevcut kayıt kuralları geçerli.
- Alembic 003, kaynak anahtarları, alım partileri, ham satırlar ve olayları ekler. Kaynak türü, saat dilimi ve referans tarihi parti üzerinde saklanır. Parti aynı zamanda kalıcı kuyruk kaydıdır. Ham satırlar ve parti tek işlemde yazılır. Worker kilitleyerek alır, en fazla üç kez dener. Hatalı satır gerekçesiyle saklanır.
- Admin dosya veya API ile yükler. Tüm roller GET /api/logs üzerinden arayabilir. Ham metin, kaynak, alım kimliği, durum, IP, hesap, işlem, sonuç ve olay zamanı filtreleri, 50 satırlık sayfalar ve açılır ham/ayrıştırılmış görünüm eklendi.
- POST /api/ingest?kind=linux&zone=Europe/Istanbul&reference=2026-01-01 gövdesi UTF-8 metindir. En fazla 1 MiB, 5000 satır ve satır başına 65536 karakter kabul edilir. Genel IP hız sınırı uygulanır. Yanıt 202 ile id ve total döner. zone varsayılanı UTC, reference varsayılanı alım anıdır. Yılsız auth.log için kaynak yerel saatinde referansa en yakın yıl seçilir.
- kind seçenekleri linux (klasik auth.log), nginx (common/combined), windows (Security JSON, Event/System ve EventData veya düz alanlar), json (timestamp veya occurred_at ve action zorunlu). JSON girdileri satır başına bir nesnedir. Örnek {"timestamp":"2026-12-17T12:00:00Z","action":"login","account":"ada","src_ip":"192.0.2.1","outcome":"failure"}
- Admin oturumu ve CSRF ile POST /api/keys?kind=json 30 günlük kaynağa özel anahtar oluşturur. Yanıttaki token yalnız alım için Authorization Bearer başlığında kullanılır. İptal için DELETE /api/keys/{id}. Veritabanında yalnız özet tutulur.
- Worker açılışta ve saatte bir alım zamanına göre saklama süresini aşan partileri ham ve normalize kayıtlarıyla siler. Varsayılan 90 gün. Audit kapsam dışıdır.
- Sonuçlar • Pytest 22/22 geçti (SQLite ve fakeredis, bir AnyIO kullanımdan kaldırma uyarısı). Dört biçim, yıl geçişi, satır hataları, arama, sayfalama, yetki, anahtar iptali, sınırlar, yeniden deneme ve temizleme test edildi. Ruff check ve format --check, TypeScript ve Vite üretim derlemesi geçti.
- Docker CLI yok. Compose, gerçek PostgreSQL/Redis, Nginx ve servisler arası test çalıştırılamadı. Uzak GitHub Actions ve tarayıcı E2E çalıştırılmadı. Burada duruldu.

## Alım düzeltmeleri ve aşama 3 • 17 Aralık 2026

- Dört yeni regresyon testi önce eski kodda başarısız oldu. Linux klasik ve ISO 8601 zamanlarını kabul eder. Özetlenmiş SSH ve PAM giriş hataları N deneme olarak sayılır. Windows 4624 ve 4625 için Id, MachineName, TimeCreated (ISO veya /Date(ms)/), Properties ve düz alanlar desteklenir. README PowerShell 7 ile satır başına tek nesne üretir. Form tarayıcının saat dilimini kullanır, bulunamazsa UTC seçer. API varsayılanı UTC kaldı.
- Alembic 004 kural sürümlerini, alarmları ve kanıt bağlantılarını ekler. Worker olay ve alarmı aynı işlemde kaydeder. Geç kayıtlar etkilenen zaman pencerelerini yeniden değerlendirir. Aynı sürüm, kural, grup türü ve tetikleyici olay için tek alarm tutulur. Eşik üzerindeki her yeni tetikleyici ayrı alarm üretebilir. Kanıt olarak son 20 hata satırı ve tetikleyen olay bağlanır.
- Varsayılan pencere 300 saniye, iki sınır dahil. Eşit zamanlarda ham kayıt kimliği sıralamayı belirler. Aynı IP veya hesapta 10 hata kaba kuvvet, ardından aynı pencerede başarı kritik alarm üretir. Parola püskürtme için aynı IP’de 5 farklı hesap seçildi. Tekrarlanan hesap bu sayıyı artırmaz.
- Başlangıç ağırlıkları sırasıyla kaba kuvvet için 50, parola püskürtme için 60, başarı için 75. Eşik üzerindeki her birim 1 puan ekler, ek puan 10 ile sınırlıdır. IP itibarı ve anomali bilinmiyor ve katkıları sıfırdır.
- Tehditler bölümünde tüm roller alarmları yenileyebilir ve sayfalayabilir (GET /api/alerts). Admin GET /api/rules ve PUT /api/rules ile doğrulanmış ayarları sürümler. Yeni sürüm sonraki parti işlenirken uygulanır.
- Yerel sonuçlar • Pytest 31/31 geçti (SQLite ve fakeredis, bir AnyIO uyarısı). Ruff lint ve biçim, TypeScript ve Vite üretim derlemesi geçti. Saat dilimi testi kaynak kodu denetler. Windows testi sentetik JSON kullanır. Canlı Windows Security dışa aktarımı, tarayıcı E2E ve uzak CI çalıştırılmadı. Docker CLI yok, gerçek PostgreSQL ve Compose doğrulanamadı. 3. aşamada duruldu.


## Alarm tekilleştirme ve aşama 4 • 17 Aralık 2026

- Önce iki regresyon testi eklendi. Eski kodda ilk sayfada 50 alarm döndü ve geç kayıtlar kimlikleri değiştirdi. Artık 100 başarısız giriş ve 1 başarı tam iki alarm üretiyor. Kaba kuvvet 60, başarılı giriş Kritik 85 puan. Tek parti ve başarıdan sonra gelen 50 eski hata test edildi.
- Aynı kural sürümünde IP ve hesap aynı tetikleyicide birleşir. Açık veya incelenen vaka kapanana kadar grup eşleşmeleri mevcut alarmı günceller. Zaman penceresi eşiği belirler. Sayı ve puan, açık alarmın tekil kanıtlarının toplamına dayanır. Püskürtmede farklı hesaplar sayılır. İlk ve son görülme olay zamanındadır. Eski 20 satırlık sınır kaldırıldı.
- Alembic 005 her alarma aynı kimlikle bir vaka bağlar. 004’ten gelen geçmiş alarmlar korunur ve geriye dönük birleştirilmez. İlk geçişte iki zaman da eski tetikleyici zamanıdır. Vaka ve geçmiş, bağlı alarmın saklama süresine tabidir.
- Panelde önem filtreleri, arama, açılır vaka satırları, son 24 saat grafiği, önem dağılımı ve açık vakalara ait riskli IP’ler bulunur. Konum verisi gelene kadar harita alanı boş durumu gösterir. Panel tüm vakaları tek istekte getirir. Büyük veri yükü denenmedi.
- Analyst ve Admin atama, not ve durum değişikliği yapar. Viewer salt okur ve kendi bildirimlerini okundu işaretleyebilir. Kapalı vakalar yeniden açılmaz. Yeni alarm ve vaka değişikliklerinde kullanıcı başına bildirim aynı işlemde kaydedilir.
- Nginx üzerinden /api/live oturum ve Origin doğrular. Redis değişiklik sinyalinden ve yeniden bağlantıdan sonra panel ve tehditler REST verisini yeniler. Bağlantıda oturum tekrar kontrol edilir.
- Ayarlar altında Admin kaynak türüne göre 30 günlük anahtar oluşturur, değeri bir kez görür ve anahtarı iptal edebilir. GET /api/keys yalnız kimlik, tür, bitiş ve iptal zamanını döndürür.
- Pytest 36/36 geçti (SQLite ve fakeredis, bir AnyIO kullanımdan kaldırma uyarısı). Ruff check ve format --check, TypeScript ve Vite üretim derlemesi geçti. Docker CLI yok. PostgreSQL yükseltmesi ve izinler, gerçek Redis, Nginx, Compose, tarayıcı E2E, 10 saniyelik canlı kabul süresi ve uzak CI doğrulanmadı. 4. aşamada duruldu.

## Arayüz düzeltmeleri ve aşama 5 • 17 Aralık 2026

- PROMPT.md teslim edilen arşivde yoktu. Arayüzde kullanıcının dört maddesi ve bu günlüğün arayüz bölümü esas alındı.
- Altı menü bağlantısı ayrı ekran açar. Threats alarm listesini ve yöneticiye özel kuralları içerir. Incidents vaka inceleme, atama, not ve durum işlemlerini içerir. Dashboard önem filtresiyle kural sayılarını (Top Offenses) ve son güncellenen beş vakayı (Recent Incidents) gösterir. Log Timeline olay zamanına göre son beş kayıttır. Başarısız giriş sayacı son 24 saatte login ve 4625 hatalarını, Linux tekrar sayılarıyla birlikte sayar.
- Alembic 006 olay silinince silinen insights tablosunu ekler. Compose insights servisi kurallardan bağımsız çalışır. Pandas ve Isolation Forest önceki saatlerdeki en fazla 10.000 olayı kullanır. En az 48 IP-saat örneğinden sonra UTC saati, IP başına saatlik hacim ve bilinen konum sıklığıyla sapmayı ölçer. Her turda aynı saatten en fazla 1.000 yeni olay işlenir. Bulgular analiz anındaki hacmi gösterir. Geç gelen kayıtlar eski bulguları yeniden eğitmez.
- Threats altında son 30 anomali, karşılaştırma değerleri ve en yoğun 20 IP geçmişi bulunur. Dashboard riskli IP konumlarını metin olarak gösterir. Harita çizilmedi. Harici servise veri gönderilmez. Konum ve itibar için isteğe bağlı yerel JSON kaynağı .env örneği aşağıdadır. Değişiklikler insights yeniden oluşturulduktan sonra yeni analizlere uygulanır.

      IP_FEED='{"192.0.2.1":{"location":"TR","risk":7}}'

- Risk sürümü 2, kanıtlardaki en yüksek IP riskini (0–10) ve pozitif sapmada 10 puanı ekler. Bilinmeyen değerler boş kalır. Toplam en çok 100. Analiz bitene kadar temel kural puanı görünür.
- Reports ekranında tüm oturumlu roller vaka raporu indirebilir. Son görülme tarihine göre iki UTC günü de dahil edilir. 10.000 vaka aşılırsa aralık daraltılmalıdır. PDF ve UTF-8 CSV aynı alanları kullanır. CSV formül başlangıçları korunur. İstekler mevcut audit katmanından geçer.
- Yerel sonuçlar • Pytest 39/39 geçti (SQLite ve fakeredis, bir AnyIO kullanımdan kaldırma uyarısı). Yeni testler model bekleme ve sapma tespiti, IP katkısı, tekrarsız analiz, rapor tarihleri ve biçimleri, CSV koruması, zaman akışı ve giriş sayacını kapsar. Ruff check, Ruff format --check, TypeScript ve Vite üretim derlemesi geçti.
- Docker CLI yok. Compose, gerçek PostgreSQL izinleri ve yükseltme, Redis, Nginx, canlı süre, tarayıcı ve uzak CI doğrulanmadı. 5. aşamada duruldu.

## Düzeltmeler ve aşama 6 • 17 Aralık 2026

- UTC saat sıklığı dengeli olduğunda saat özelliği sabit kalır. Isolation Forest puanı eğitim dağılımının yüzde 99 eşiğini 0,02’den fazla aşmalıdır. Hacim ayrıca 5, geçmiş medyanın üç katı ve yüzde 99 hacmin 1,5 katı arasındaki en büyük değeri aşınca işaretlenir.
- İki IP, 14 gün ve saatte bir başarılı girişle 672 kayıt işlendi. İlk 48 örnek ısınma süresidir. Kalan 624 kayıtta oran %2 altındadır. Son IP-saatte 20 girişe çıkış yakalandı.
- Alembic 007 eski analizleri ve ilişkili alarm puanlarını yeniden hesaplar. Regresyon testi yanlış 10 puanlık katkıyı kaldırıp 7 itibar puanını korudu (67 → 57). Arşivde çalışan veritabanı yoktu. Geçiş mevcut kurulumda henüz uygulanmadı.
- Menü geniş ekranda altı sütun kullanır. 850 px ve altında satır kaydırır.
- tests/e2e/run.sh temiz Compose projesinde PostgreSQL 16 ve Redis 7 ile oturum, yetki ve Playwright akışını çalıştırır. live.mjs menü hizasını ve sentetik girişlerden panele 10 saniye sınırını denetler. CI sürüm etiketlerinde kurulum paketi üretir. README yükseltme ve test adımlarını içerir.
- Yerel sonuçlar • SQLite ve fakeredis ile 42/42 pytest geçti. Bir AnyIO uyarısı var. Ruff, TypeScript, Vite ve Node sözdizimi kontrolü geçti. Docker CLI yok. Gerçek servisler, Chromium yerleşimi, canlı süre ve uzak CI doğrulanmadı. 6. aşamada duruldu.

## Bölüm A · 17 Aralık 2026

- Referans görseli arşivde veya mesajda görünmedi. Kullanıcının yazılı tarifinden hareketle Türkçe, yoğun bir güvenlik paneli hazırlandı. Menü bağlantıları ve mevcut roller korundu. Ham kayıt, teknik alan adı, kullanıcı girdisi ve dışa aktarım kodları değiştirilmedi.
- Renkli simgeli önem kartları, son 24 saatin çizgi grafiği, halka dağılımı, sıralanabilir tablolar ve sağdan açılan ayrıntılar eklendi. Vaka notu, atama, durum, kanıt, bildirim, filtreler ve rapor indirme korundu. Boş, yükleniyor ve hata durumları gözden geçirildi. Rapor yanıtına kayıt sayısı eklendi.
- Natural Earth sınırları çevrimdışı çalışır. Mevcut API en riskli beş aktif IP’yi sağlar. Yerel analizde ülkesi tanınanlar ülke düzeyinde işaretlenir. Konum tahmin edilmez. Şema değişikliği veya veri taşıma yok.
- Pytest 42/42, Ruff kontrol ve biçim, TypeScript ve Vite üretim derlemesi geçti. Bir AnyIO kullanımdan kaldırma uyarısı var.
- Playwright ve Edge ile geçici SQLite, fakeredis, FastAPI ve worker üzerinde sınandı. Test girişleri yalnızca izole ortama gönderildi. 1440 px menü, canlı alarm (son koşu 2,42 saniye), iki puanla çift yönlü sıralama, ülke işareti, grafikler, yan panel, vaka bağlantısı, altı sayfa, 390 px ekran, ağ hatası ve yeniden arama geçti.
- Yerel Docker CLI yok. Bu sürüm gerçek PostgreSQL, Redis, Nginx ve uzak CI ile tekrar denenmedi. Çalışan kurulum ve mevcut veriler üzerinde işlem yapılmadı. Bölüm A sonunda duruldu.

## B · İzole kopya
- 1. Kartların altında alarm tablosu. TypeScript geçti.
- 2. Dosya ve Windows Event Log ajanı. Kesinti ve yeniden başlatma testi geçti. Gerçek kanal denenmedi.
- 3. Nginx üç kural testi geçti.
- 4. Vaka içindeki ortak IP zaman çizelgesi Linux ve Nginx testi geçti. Bağımsız vaka kimlikleri korunur.
- 5. Altı kural için olası ATT&CK etiketi ve öneriler. TypeScript geçti.
- 6. Liste eşleşmesi ve güvenilen IP önceliği geçti. Dosyadan çevre ayarı üretilebilir.
- 7. Kapalı varsayılan, kritik filtre ve tekrarsız gönderim taklit HTTPS ile geçti.
- 8. TOTP kurulum, zorunluluk, giriş ve tekrar engeli geçti. 008 gerekli.
- 9. Kuyruk, işleyici sinyali ve kaynak türü sessizliği testi geçti.
- 10. Nginx 1.28 yapılandırması geçici sertifika, yerel port ve test köküyle HTTPS 200. PostgreSQL 16.10 geçiş fonksiyonları ve pg_dump/pg_restore ile ayrı veritabanında 16 tablo eşleşti. Compose denenmedi.

### Son tekrar
47/47 pytest (SQLite ve fakeredis, bir AnyIO uyarısı), 1/1 ajan testi, Ruff kontrol ve biçim, TypeScript, Vite ve live.mjs sözdizimi geçti. Nginx HTTPS 200 ve PostgreSQL 16.10 ayrı veritabanına geri yükleme tekrar geçti. 001–008 fonksiyonları doğrudan çalıştırıldı, 16 tablo ve başlangıç verisi karşılaştırıldı. Üretim kayıtları kullanılmadı.
Docker CLI bulunamadı. Compose, gerçek Redis, Docker yedek sarmalayıcısı, tarayıcı E2E, gerçek Windows kanalı, Linux hizmeti, dış webhook ve canlı sertifika doğrulanmadı. Kaynak türü bazında sağlık, ortak zaman çizelgesi ve ajan teslim sınırları için KURULUM-B.md dosyasına bakın. Canlı sisteme uygulanmadı.

## 17 Aralık 2026 · Madde 1 tamamlandı
- 008 sonrasında yeni 009 migration gerekir. Mevcut TOTP kayıtları korunur. Yeni kurulumda 8 adet tek kullanımlık 128 bit kod bir kez gösterilir. Yalnız SHA-256 özetleri saklanır. Parola ile birlikte TOTP alanına girilir. Kullanılan kod silinir ve önceki oturumlar kapatılır.
- Mevcut kullanıcılar Kurtarma bölümünden kendi parolası ve yeni TOTP ile kod üretir. Yönetici bu işlemde kullanıcı adını boş bırakır. Yenileme önceki kodların tamamını geçersiz kılar.
- Yönetici Kurtarma bölümünde kendi parolası ve hedef kullanıcı adıyla sıfırlar. Sunucu terminalinde proje dizininde docker compose exec api python -m app.reset_totp KULLANICI_ADI çalıştırılır. Önce hesap sahibinin kimliğini doğrulayın. İki yöntem de denetim kaydı bırakır, TOTP ve kodları siler, tüm hedef oturumlarını kapatır. Yeniden kurana kadar yalnız parola ile giriş mümkündür.
- İzole testlerde 49 farklı backend testi geçti. İlk koşuda 45 geçti, sklearn eksikliği nedeniyle başarısız 3 analiz testi yerel ml dizini eklenince geçti. Ardından terminal ve rol testi ayrıca geçti. AnyIO uyarısı var. Ajan 1/1, Ruff, TypeScript ve Vite geçti. Projenin SQLite ve fakeredis testleri kullanıldı. Canlı veri alınmadı, performans verisi üretilmedi.
- Docker CLI bulunamadı. 009 PostgreSQL üzerinde, Compose ve tarayıcı akışı doğrulanmadı. Canlı kurulum değiştirilmedi.
- Kalan çalışma bütçesi nedeniyle 2–7 başlatılmadı. Sırada madde 2 var. Bir milyon gerçek olayın erişilebilirliği doğrulanmadı.

## 17 Aralık 2026 · Madde 2 · Alım ve ajan kuyruğu
- API boş veya yalnız boşluk içeren satır, geçersiz UTF-8, NUL ve 65536 karakteri aşan satır için X-Ingest-Rejection başlığında neden döndürür. Önce API'yi güncelleyin. Ajan her istekte tek kayıt yollar.
- Ajan SQLite veritabanında rejected tablosunu otomatik oluşturur. Ham baytları, kuyruk kimliğini, sebebi ve zamanı kaydetme ile kuyruktan silme tek işlemdir. Sebep ve kimlik loglanır, gönderim sürer. 1 MiB üstü tek kayıtta 413 de kalıcıdır.
- Bağlantı hatası, 429, 5xx, 401/403 ve belirsiz yanıtlar kuyruğu korur. Ajan yeniden dener. Süresi dolan anahtar için yeni TOKEN ile aynı durum dosyasını kullanarak ajanı yeniden başlatın.
- Yerel ajan testleri 4/4 geçti. SQLite ve fakeredis ile tam pytest koşusu 56 geçti bildirdi, süreç çıkış kodu doğrulanamadı. Sonradan eklenen süre aşımı testi dahil 8 hedefli test geçti (toplam 57 farklı backend testi, bir AnyIO uyarısı). HTTP gönderimleri taklit edildi. Canlı kurulum değiştirilmedi.

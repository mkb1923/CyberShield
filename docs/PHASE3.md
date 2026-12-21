# CyberShield V13 · Phase 3 teknik teslimi

Başlangıç noktası `v13/enterprise-ui` dalındaki `0a48b73` kaydıdır. Phase 2 zaten kimlik doğrulama ve web kurallarını, yedi korelasyon kuralını, risk bileşenlerini, vaka grafiğini, yapılandırılmış aramayı, STIX alt kümesini, özel kuralları ve onay akışını içeriyordu. Bu sürüm bu bileşenleri genişletir. Git geçmişi, geçişler, API kimlik doğrulaması, RLS ve mevcut testler korunmuştur. Yeni harici servis veya çalışma zamanı bağımlılığı yoktur.

## Windows üzerinde ayrı kurulum

Docker Desktop Linux kapsayıcı modunda çalışırken Git ve Docker Compose v2 bulunan PowerShell'de arşivin bulunduğu dizinden çalıştırın. Yeni proje adı ve boş hedef dizin kullanılır. Bu komutlar mevcut kurulumların verilerini içeri almaz.

```powershell
git clone --branch v13/security-intelligence .\CyberShield-V13-Phase3.bundle .\CyberShield-V13-P3
Set-Location .\CyberShield-V13-P3
$env:CS_WEB_PORT = "18085"
$env:ORIGIN = "http://localhost:18085"
$env:APP_VERSION = "13.0.0-phase3"
$env:CS_EXTERNAL_NOTIFICATIONS = "0"
docker compose -p cybershield13p3 -f compose.yaml config --quiet
docker compose -p cybershield13p3 -f compose.yaml up -d --build --wait
docker compose -p cybershield13p3 -f compose.yaml ps
docker compose -p cybershield13p3 -f compose.yaml exec api python -m app.bootstrap
Start-Process "http://localhost:18085"
```

Bootstrap ilk boş kullanıcı tablosunda bir defa çalışır. Aynı PowerShell oturumunda durdurmak için `docker compose -p cybershield13p3 -f compose.yaml stop` kullanın. Sonraki oturumlarda ortam değişkenlerini tekrar ayarlayın. Eski kurulumun .env dosyasını veya birimlerini bağlamayın. Docker burada çalıştırılamadı.

## Yapılandırma ve kararlar

- Kurallar ekranında korelasyonlar varsayılan olarak kapalıdır. Yönetici olarak gerekli kuralları seçip kaydedin. Mevcut ayarlar JSON alanında saklanır. Şema revizyonu 016 değişmedi. Yükseltme provası için ayrı Phase 2 kopyasında yedek alın, yeni kodu kurun ve mevcut migrate hizmetinin tamamlandığını doğrulayın. Eski sürüme dönmeden önce önceki korelasyon ayarlarını geri yükleyin. Eski doğrulayıcı yeni alanları tanımaz.
- Kalıcı durum, kuruluşa ait olaylar, alarm bağlantıları ve vaka kayıtlarıdır. Hesap, kaynak IP ve sunucu başına paketin ilk ve son zamanları ile bunların bir pencere ilerisindeki en son bağlantılı olay değerlendirilir. Hem başlangıç hem bitiş dahildir. Zaman sırasına uyan en güçlü iki veya üç aşama seçilir. Bu ilişki bir çıkarımdır. Vaka grafiğindeki zaman çizelgesi kaydedilmiş gözlemleri gösterir. Aynı olay birden fazla algılama ile bağlantılı olabilir.
- Bir boyutta ilk 200 farklı anahtar, sorguda en yeni 1.000 alarm/kaynak grubu, bağlantıda 500 ham satır ve açıklamada 30 kanıt sınırı vardır. Gecikmiş olaylar için tüm olası ara pencereler taranmaz. Korelasyonun işlem veya PID düzeyinde takibi yoktur. Tekrarlanan alarm bağlantılarını mevcut motor ayıklar. Kapalı vaka için bekleme süresi son olay zamanından hesaplanır. Sıfır bu ek kısıtı kapatır. Analist bastırmaları ayrıca geçerlidir.
- Günlük etkinlik kuralı, dokunulan son üç UTC gününü ayrı ayrı inceler. Öğrenme dönemi varsayılan 14 gün, asgari örnek 7 etkin gündür. Eksik günlere sıfır yazılmaz. Sunucu profili başlangıçta kapalıdır. Etkin gün medyanı M, mutlak sapmalar medyanı D ise eşik, asgari hacim, M × katsayı ve M + 3 × 1,4826 × D değerlerinin en büyüğünün yukarı yuvarlanmasıdır. Soğuk başlangıçta alarm yoktur. Sapma puanı min(100, yuvarla(50 × hacim / eşik)) olarak hesaplanır. Kapsam etkin günlerin öğrenme dönemine oranıdır. Bu oran saldırı olasılığı değildir.
- Alarm riskine yuvarla(ağırlık × puan × kapsam yüzdesi / 10000) eklenir. Ağırlık 0–15, varsayılan 5. Mevcut 0–100 sınırı ve zaman aşımı indirimi sürer. Hesaplar geçmiş verilere dayanır. Yeni bir makine öğrenmesi modeli eğitilmedi. Bağımsız varlık risk geçmişi eklenmedi.
- Özel kurallarda kayan pencere sayaçları yeni olayı içeren en güçlü pencereyi seçer. Önceki daha yüksek zirve yeni eşleşmeyi gizlemez. Aynı gruptaki önceki zirve alarm kaydında kalabilir. /api/rules/custom/test ile en fazla 2.000 sentetik olay deneyin. Canlı değerlendirmede sorgu başına son 50.000 satır sınırı nedeniyle yoğun akışlarda eksik sonuç mümkündür. Sigma ayrıştırıcısı eklenmedi.
- /api/intel/iocs üzerinden kaynak, güven ve geçerlilik süresi girilir. Alan adı IDNA ile normalleştirilir. Benzer adların yanlış eşleşmesi sınırlandırılır. HTTP(S) URL doğrulaması yapılır. Eski URL küçük harf karşılaştırması sürer. Dosya özeti, TAXII ve yeni ATT&CK kataloğu eklenmedi. Mevcut ATT&CK eşlemeleri sezgiseldir.
- /api/hunt/search için start ve end zorunlu, en fazla 366 gün, 10 koşul ve sayfada 200 sonuç vardır. Alanlar src_ip, account, host, action, outcome. İşleçler eq, neq, contains, in, cidr ve exists. in için 1–50 değer gerekir. CIDR yalnız PostgreSQL üzerinde kaynak IP ile kullanılır. PostgreSQL arama işlemi her SQL ifadesine 5 saniye tanır. Toplam istek süresi daha uzun olabilir.
- Playbook varsayılanı dry-run olarak kalır. Devre dışı iş akışı veya kapalı vaka sürdürülemez. Başarısız çalıştırma en fazla üç kez yeniden denenebilir. Her deneme aktör ve zamanla kaydedilir. Mevcut onay ve görev ayrımı ayarlarını kontrol edin. Dış sistemlerde eylem gerçekleştirilmedi. Yeni genel acil durdurma veya harici işlem geri alma mekanizması yoktur.

## Tekrarlanabilir ölçüm

Python 3.12 ile backend dizininde ayrı bir sanal ortam kullanın. CS_PG_URL yalnızca geçici test veritabanları ve rol oluşturabilen yalıtılmış PostgreSQL kümesine işaret etmelidir. Test kümesi ve Redis hiçbir üretim verisi içermemelidir.

```sh
python -m pip install -r dev.txt
python -m pytest -q
python -m pytest -q -s lab/evaluate.py
python -m lab.bench_rule
CS_REDIS_URL=redis://127.0.0.1:16382/13 python -m pytest -q -s lab/queue_pg.py
ruff check app tests lab
cd ../frontend && npm ci && npm run build
cd ../backend
python -m pip install playwright
python -m playwright install chromium
ORIGIN=http://127.0.0.1:18085 python -m pytest -q lab/browser_phase3.py
```

CS_PG_URL tanımlanmazsa PostgreSQL testleri atlanır. Kuyruk testi boş Redis 7 veritabanı 13 bekler. Tarayıcı testi için 18085 boş olmalıdır. CHROMIUM tanımlıysa o çalıştırılabilir dosya kullanılır.

| Deney | Sonuç |
| --- | --- |
| SQLite, TestClient, 160 olay, 12 ayrı sentetik kaynak | Varsayılan brute_force IP kuralı için TP 4, FP 1, TN 5, FN 2. Kesinlik %80, duyarlılık %66,7, F1 %72,7. Aynı IP için ek alarm 0. |
| Aynı deney | Alım ve işleme 353,7 olay/sn, ortanca paket 28,6 ms, arama 11,1 ms. Test süreci tepe RSS 171.296 KiB. |
| PostgreSQL 16.2, Redis 7.4.2, TestClient, tek çalışan | 10 × 100 sentetik kayıt, 10 bekleyen paket, 10 tamamlanan, 0 başarısız, 10 çok aşamalı alarm. Çalışan 439,6 olay/sn. Yalnız korelasyon fonksiyonunda 1.209,5 girdi/sn. |
| Aynı kuyruk deneyi | Ortanca alım API süresi 12,3 ms, paket işleme 206,9 ms, arama 19,0 ms. Ağ geçidi ve gerçek zamanlı uçtan uca alarm gecikmesi ölçülmedi. |
| Özel kural mikro ölçümü | 3.000 kayıt ve 500 farklı hesap. Beş çalışmanın ortancası 371,651 ms'den 2,445 ms'ye düştü. İlk 500 kanıt kimliği aynı kaldı. |

Ayrı değerlendirme dosyasındaki etiketler senaryo amacına göre tanımlandı. Güncel olmayan servis parolası yanlış alarma, kısa ve düşük frekanslı iki dizi kaçırmaya yol açtı. Bu küçük sentetik veri kümesi bağımsız saha doğrulaması sağlamaz. Genel platform başarısı, vaka gruplama doğruluğu, çok düğümlü kapasite ve tüm ATT&CK kapsamı ölçülmedi. Redis 6 ile ilk kuyruk denemesi 503 verdi. Redis 7.4.2 ile aynı deneme geçti. Tarayıcı testi Türkçe giriş, ayarlar, alarm kanıtları ve 390 piksel taşma kontrolünü kapsar. Tüm dil ve tema kombinasyonları yeniden çalıştırılmadı.

## Son kontroller

Regresyon 243 geçti, 0 başarısız, 0 atlanan, 118,49 saniye. Önceki 232 test değişmeden kaldı. Bir TestClient kullanımdan kaldırma uyarısı alındı. PostgreSQL geçişleri, eski revizyonlardan yükseltme, tekrarlı geçiş, veri korunumu ve RLS kontrolleri pakete dahildir. Üç bağımsız laboratuvar testi ayrıca geçti. Ruff ve TypeScript/Vite derlemesi geçti. On dilde 1.449 anahtar kontrol edildi. Docker motoru mevcut olmadığı için Compose, Windows ve nginx ile uçtan uca doğrulama yapılmadı. Mevcut V12 kurulumuna erişilmedi. Dalların geçmişi için git log --oneline v13/enterprise-ui..HEAD komutunu kullanın.

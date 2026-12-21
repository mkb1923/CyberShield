# CyberShield V13 Phase 3.5 · Algılama ve istihbarat

Kaynak dal `v13/security-intelligence`, başlangıç kaydı `5f7bd35`, teslim dalı `v13/detection-expansion`. Bu sürümü önce ayrı ortamda değerlendirin. Genişletilmiş kimlik doğrulama kuralı varsayılan olarak kapalıdır. Ek sinyaller daha fazla gerçek vakayı yakalarken yanlış alarm maliyetini artırdı.

## Kurulum ve geçiş

PowerShell'de Git, Docker Desktop (Linux kapsayıcıları) ve Compose v2 ile paketin bulunduğu dizinden çalıştırın. Aşağıdaki hedef klasör, proje adı ve 18086 portunun boş olduğu varsayılır. Eski ortamın dosyalarını veya birimlerini bağlamayın.

```powershell
git clone -b v13/detection-expansion .\CyberShield-V13-Phase3.5.bundle .\CyberShield-V13-P35
Set-Location .\CyberShield-V13-P35
$env:CS_WEB_PORT = "18086"
$env:ORIGIN = "http://localhost:18086"
$env:APP_VERSION = "13.0.0-phase3.5"
$env:CS_EXTERNAL_NOTIFICATIONS = "0"
docker compose -p cs13intel035 -f compose.yaml config --quiet
docker compose -p cs13intel035 -f compose.yaml up -d --build --wait
docker compose -p cs13intel035 -f compose.yaml ps
docker compose -p cs13intel035 -f compose.yaml exec api python -m app.bootstrap
Start-Process "http://localhost:18086"
```

Bootstrap yalnızca kullanıcı tablosu boşken ve bir kere çalıştırılır. Aynı oturumda durdurmak için `docker compose -p cs13intel035 -f compose.yaml stop` kullanın. Yeniden açarken çevre değişkenlerini tekrar ayarlayın. Yeni proje için Docker doğrulaması burada yapılamadı. Kullanıcının Phase 3 kurulumuna erişilmedi.

**Geçiş 017** mevcut gösterge satırlarını koruyarak tür kısıtını genişletir. Kurum ayarlarına hash istisnaları ile çevrimdışı katalog alanları ekler. Risk gözlemleri için zorunlu RLS, zaman, alarm ve GIN indeksleri kurar. Üretimde yükseltmeden önce yedeği bağımsız bir ortamda geri yükleyin. Yalnız o kopyadaki yazıcıları kapatıp yeni migrate servisini çalıştırın. 017 damgasını, mevcut olay ve denetim satırlarını, RLS ve indeksi denetleyin. Tekrar çalıştırma güvenliği sınandı. Hata halinde damgayı elle değiştirmeyin. Geri dönüş için önceki kod ile işlem öncesi yedekten dönün. 016 test verisi korundu, testin beklediği son sürüm 017'ye taşındı. Eski geçiş dosyaları değişmedi.

## Algılama sonuçları

Phase 3'teki 12 kaynaklık küçük deneyde doğrudan IP eşiği 4 doğru pozitif, 1 yanlış pozitif, 5 doğru negatif ve 2 yanlış negatif verdi. Kısa dizi yeterli sayıya, yavaş dizi kısa zaman penceresindeki yoğunluğa ulaşmadı. Eski servis parolası ise bu eşiği geçti.

Yeni laboratuvar iki PostgreSQL kurumu içinde aynı kimlikleri tekrar kullanır. Geliştirme (104), doğrulama (811) ve ayrı test (3701) tohumları sırasıyla 24, 48 ve 240 senaryo üretir. Her senaryoda 50 Linux kaydı, karıştırılmış sıra, iki ayrı teslim, arka plan etkinliği ve bazı örneklerde yinelenen veya eksik alanlı kayıtlar bulunur. Önceden konan niyet etiketleri kuralların sonucundan bağımsızdır. Tüm kümeler aynı üretici ailesinden gelir. Bağımsız bir dış denetim yoktur. Test sonuçlarını gördükten sonra eşik veya etiket değiştirilmedi.

Bir senaryo için kuruma ve özgün sunucuya bağlı en az bir ilgili alarm pozitif sayıldı. Temel küme brute_force, success_after_failures, password_spraying ve credential_stuffing kurallarını içerir. Genişletilmiş küme auth_pressure ekler. Aynı kayıtların üzerinde karşılaştırma yapıldı. Eski 12 senaryonun puanlarını bu yeni tablo ile doğrudan karşılaştırmayın.

| 12.000 olay | TP | FP | TN | FN | Kesinlik | Duyarlılık | F1 | Yanlış pozitif oranı | Kaçırma oranı |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Temel |40|3|117|80|%93,0|%33,3|%49,1|%2,5|%66,7|
| Genişletilmiş |96|24|96|24|%80|%80|%80|%20|%20|

| Senaryo türü | Alarm çıkan / toplam | Yorum |
|---|---:|---|
| Mesai içi |0/20|Olağan|
| Mesai dışı |0/20|Olağan|
| Eski servis parolası |11/20|Yanlış alarm|
| Kullanıcı hatası |10/20|Yanlış alarm|
| Ortak adres |3/20|Yanlış alarm|
| Bakım trafiği |0/20|Olağan|
| Kısa yoğun dizi |17/20|Beklenen|
| Yavaş dizi |17/20|Beklenen|
| Dağıtık kaynaklar |20/20|Beklenen|
| Hataların ardından başarı |19/20|Beklenen|
| Çok hesaplı dizi |20/20|Beklenen|
| Çok seyrek dizi |3/20|Beklenen|

Doğrulama kümesinde genişletilmiş sonuç TP 19, FP 5, TN 19 ve FN 5 oldu. Ayrı testte 149 ilgili alarm içinde aynı sunucu, kural, boyut ve anahtara sahip ek alarm yoktu. Çoklu alarm üreten 26 senaryonun 26'sı kendi içinde tek vakadaydı. Bu ölçüm farklı senaryoların yanlış birleştirilmesini dışlamaz. Çok kaynaklı olaylar, ayrıcalık ve davranış sapmaları ayrı regresyon örneklerinde kontrol edildi. Bu kategorilerin saha başarısı için ölçüm yoktur.

## İşletim

**Kurallar ve korelasyon.** Kurallar ekranında auth_pressure seçilirse varsayılan 60 dakika içinde en az beş dakikaya yayılan 12 başarısızlık, en az beş başarısızlıkla birlikte dört farklı hesap veya kaynak, ya da aynı hesaba ait beş başarısızlıktan sonra ilgili kaynakta başarılı giriş değerlendirilir. Zaman, hesap, IP ve sunucusu aynı hata kayıtları bir kez sayılır. Kaynak ve hesap eksikse bu kural karar vermez. Kazanan pencerede neden, zamanlar, sayı ve kanıtlar saklanır. Kaynak izin listeleri ve mevcut bastırma geçerlidir. Önce deneme ortamında servis ve ortak adres trafiğini kontrol edin. Davranış profilleri Phase 3 medyan/MAD yöntemini ve soğuk başlangıç korumasını kullanır. Yeni otomatik öğrenme dondurma veya servis hesabı tanıma mekanizması yoktur.

**Kapasite.** Eski 200 anahtar ve üç günlük kırpma kaldırıldı. Her alarm ve kaynak için ilk ve son bağlantı zamanı, etkilenen zamanlar ve bunları izleyen bir pencere içinde tekrar değerlendirilir. Her olası ara zamanın taranması garanti edilmez. Özel kurallar yalnız dokunulan grupları sıralı 1.024 satırlık okumalarla işler. Grup başına en fazla 100.000 aday, tek özel kural veya auth_pressure alarmında 30.000 kanıt, ilişkili sorguda 10.000 grup ve anahtar başına 2.048 uç zaman desteklenir. Aşıldığında işlem geri alınır, çalışan yeniden dener ve sonunda başarısız kuyruğuna geçirir. Sistem ekranından gecikmeyi ve hata sınıfını kontrol edin. Aynı içerik aynı sınıra çarpabilir. Kalıcı kaldığı yerden devam imleci yoktur. Korelasyon kartında 30 tanık ve en fazla 500 bağlantı tutulur. Kırpma işaretlenir. Günlük profil bağlantı sınırı 200'dür. Eski motorun diğer modüllerindeki tüm sınırlar incelenmedi.

**Acil durdurma.** Yanıt ekranında yönetici gerekçe yazar ve onaylar. Kurumun ayar kilidi daha önce başlamış kısa veritabanı işlemlerinin tamamlanmasını bekleyebilir. Durum kaydedilince yeni elle ve otomatik eylemler, playbook başlatma, onay ve yeniden deneme durur. Algılama sürer. Bekleyen işlemler otomatik yürütülmez. Ret ve iptal yapılabilir. Önceden uygulanmış işlemler otomatik geri alınmaz. İnceleme sonrası bekleyenleri reddedin veya iptal edin. Görev ayrımı açıksa farklı bir yönetici gerekçeyle simülasyona dönmelidir. Etkin moda geçiş ayrıca onaylanır. Bu kontrol kuruma özeldir. Dış altyapıdaki işlemleri durdurmaz.

**Risk geçmişi.** İstihbarat ekranında hesap, sunucu, IP veya sayısal varlık kimliği seçilir. Son 100 gözlem, alarm skoru ve gözlem zamanından itibaren yaşlandırılmış değerle gösterilir. Alarmın puanı veya bağlı varlıkları değiştiğinde görüntü kaydedilir. Puan 0–100 aralığında sezgiseldir. Aynı varlıkta farklı alarm puanlarını gösterir, birleşik ihlal olasılığı hesaplanmaz. Kurumsal saklama süresi ve alarm silinmesi geçmişi sınırlar. Geçmişe dönük hesaplama yapılmaz. Analist ve yönetici okuyabilir.

**Göstergeler.** JSON olaylarında üst düzey md5, sha1 veya sha256 alanlarını sırasıyla 32, 40 ve 64 onaltılık basamakla gönderin. Küçük harfe dönüştürme ve tür, değer, kaynak bazlı tekilleştirme uygulanır. MD5 ve SHA-1 yalnız eski kayıtların eşleşmesi içindir. Mevcut IP veya metin eşleşmesi önceliklidir. Olay başına tek gösterge seçilir. Yönetici izin listesini bir satırda bir özetle değiştirebilir. GET /api/intel/iocs/{iid}/history en çok 90 gün için 100 satır döndürür. Sonraki sayfa için before parametresine en küçük ham kimliği verin. Geçmiş eşleşmeler yeni alarm üretmez. POST /api/intel/stix?preview=true geçerli STIX 2.1 dosyasını kaydetmeden inceler. file:hashes.MD5, file:hashes.'SHA-1' ve file:hashes.'SHA-256' tek eşitlik kalıpları kabul edilir. TAXII veya harici sorgu yoktur.

**Sigma alt kümesi.** Yönetici Kurallar → Yeni özel kural → Sigma bölümünde YAML seçer veya yapıştırır. Doğrulama düzenleyicideki JSON'u değiştirir. Sentetik test ve yayımlama ayrı adımlardır. Yalnız kullanma hakkına sahip olduğunuz kuralları yükleyin. Yazar, lisans ve kimlik açıklamaya aktarılır.

```yaml
name: normalized_example
title: Normalized account check
description: Local example
logsource:
  category: normalized
level: medium
detection:
  selection:
    User: [example, demo]
    outcome: failure
  condition: selection
```

Tek selection içindeki alanlar VE, değiştiricisiz listedeki değerler VEYA olarak yorumlanır. Desteklenen alanlar account, host, src_ip, action, outcome ile User, TargetUserName, Computer, SourceIp, IpAddress ve EventID eşlemeleridir. En az bir kimlik alanı gerekir. İlk kimlik alanına göre gruplama yapılır. İlk eşleşme yeterlidir. Pencere 60 saniyedir. Tek değer için contains, IP için cidr kabul edilir. Düz metin karşılaştırması büyük/küçük harfe duyarsızdır. low ve informational düşük, medium orta, high yüksek, critical kritik olur. Sadece attack.tNNNN veya attack.tNNNN.NNN biçimindeki etiketler çevrilir. Geçerli biçim resmi katalog doğrulaması anlamına gelmez. YAML 32 KiB, JSON zarfı 64 KiB, altı seviye ve 512 ayrıştırma olayı ile sınırlıdır. Çapa, takma ad, nesne etiketi, yinelenen anahtar, joker karakter, düzenli ifade, çoklu seçim ve desteklenmeyen alanlar reddedilir. Tam Sigma uyumluluğu yoktur.

**ATT&CK.** Yetkili çevrimdışı JSON özetini İstihbarat ekranından yönetici olarak yükleyin. En fazla 1 MiB ve 1.500 teknik kabul edilir. Nesne version, source ve techniques alanlarından oluşur. Her teknik id, name, tactics (dizi), description ve isteğe bağlı revoked, deprecated (mantıksal) alanlarına sahiptir. Alt tekniğin üst kaydı aynı özette olmalıdır. Yeni yükleme önceki özeti değiştirir. Kaynak metni ve sürümü operatör sağlar. Şema doğrulanır, kaynağın resmi olduğu bağımsız doğrulanmaz. Kuralların tekniklerle ilişkisi sezgiseldir. Etkin eşlemeler, gözlenen alarmlar ve kural başına vaka sayısı ayrılır. İptal edilmiş veya kullanım dışı tekniğe etkin kapsam verilmez. Sentetik teknik doğrulaması yapılmadığında validated boş kalır. Resmi katalog pakete gömülmedi.

## Ölçümler ve sınırlar

Linux x86_64, AMD EPYC 9V74, Python 3.12, PostgreSQL 16.2, Redis 7.4.2. Kaynak kotası ve eşzamanlı sistem yükü kontrol edilmedi. TestClient ve aynı süreçte tek çalışan kullanıldı. Aşağıdaki veriler sürekli üretim kapasitesi tahmini değildir.

| Aynı 1.000 olaylık kuyruk deneyi | Phase 3 | Phase 3.5 |
|---|---:|---:|
| Çalışan olay/sn |439,6|369,2|
| Korelasyon girdisi/sn |1.209,5|900,7|
| Alım API ortanca ms |12,3|14,2|
| Arama ortanca ms |19,0|16,5|
| 3.000 olaylı ayrı özel kural deneyi, beş koşu ortanca ms |2,445|3,783|

Yeni sürümde 10 paket tamamlandı, 10 çok aşamalı alarm oluştu. Gözlenen yavaşlama tek başına belirli bir kod değişikliğine bağlanamaz. Test ortamında ayrı süreçler eşzamanlı çalıştı. Eski 160 olaylık IP kuralı yeniden çalıştırıldığında aynı TP 4, FP 1, TN 5 ve FN 2 elde edildi.

| Kümülatif olay | Bulunan / beklenen | Alım ve işleme olay/sn | Alım p50/95/99 ms | Çalışan p50/95/99 ms | Toplam p50/95/99 ms | Veritabanı büyümesi |
|---|---:|---:|---|---|---|---:|
|10.000|4/4|7.366|71/73/73|255/405/405|326/478/478|8.306.688 B|
|50.000|20/20|6.520|73/93/105|291/411/459|373/483/528|40.083.456 B|
|100.000|40/40|6.732|69/90/105|275/433/465|358/497/528|79.896.576 B|

Kümülatif deneyde her 2.500 olaydan 14'ü kimlik doğrulama, kalanı envanter kaydıdır. Yalnız auth_pressure korelasyonu açıldı. Her pakette tek benzersiz sinyal bulundu, kopya alarm görülmedi. En büyük koşuda kuyruk gecikmesi 62/80/98 ms (p50/95/99), test süreci tepe RSS 187.212 KiB. Toplam süre, paket gönderiminden çalışanın alarmı veritabanına yazıp dönmesine kadardır. Dış ağ veya kullanıcı arayüzüne ulaşma süresi ölçülmedi. Bu yoğunluk, 1.000 olaylık kimlik doğrulama iş yükünden farklıdır. Ayrı 12.000 olaylık testin son koşusunda 300 kayıtlık paketlerde 252/401/474 ms ve 1.164 olay/sn ölçüldü.

İlk 200 kimlikten sonraki eşleşme ile 1.002 alarm grubuna yayılan iki kaynağın tespiti kontrol edildi. SQLite tek gruplu testte ilk kayıttaki özel kural eşleşmesi 10.000, 50.000 ve 100.000 satırda korundu. Üretim verisinde sınırsız tamlık iddiası yoktur.

## Yeniden çalıştırma

Önce frontend dizininde npm ci ve npm run build çalıştırın. Ardından backend dizininde yalıtılmış Python ortamına dev.txt bağımlılıklarını kurun. CS_PG_URL yalnız test için ayrılmış bir PostgreSQL kümesinde veritabanı ve rol oluşturabilen test kullanıcısını göstermelidir. Her Redis laboratuvarı için 16382 portunda ayrı boş bir yerel Redis 7 örneği kullanın. Paylaşılan Redis verilerini silmeyin. Tarayıcı laboratuvarını 18086 boşken bağımsız çalıştırın.

```sh
python -m pip install -r dev.txt
ruff check app tests lab
python -m pytest -q
python -m pytest -q -s lab/evaluate.py
for split in development validation heldout; do CS_SPLIT=$split python -m pytest -q -s lab/challenge.py; done
python -m lab.bench_rule
CS_REDIS_URL=redis://127.0.0.1:16382/13 python -m pytest -q -s lab/queue_pg.py
# Sonraki koşu için yeni ve boş bir yerel Redis örneğine geçin.
CS_REDIS_URL=redis://127.0.0.1:16382/13 python -m pytest -q -s lab/volume.py
python -m pip install playwright
python -m playwright install chromium
ORIGIN=http://127.0.0.1:18086 python -m pytest -q lab/browser_phase3.py
```

Tarayıcı laboratuvarı isteğe bağlı CHROMIUM değişkeniyle yerel çalıştırılabilir dosya seçebilir. Testler eski kurulumları kullanmaz. Son kayıtları görmek için proje kökünde `git log --oneline v13/security-intelligence..HEAD` çalıştırın.

## Doğrulama kaydı

- Son regresyon 120,06 saniye sürdü. 251 test geçti, 0 başarısız, 0 atlanan, 0 hata. TestClient için bir kullanımdan kaldırma uyarısı var. Önceki 243 kontrol korundu. Ayrı laboratuvar koşuları bu toplama dahil edilmedi.
- Temiz PostgreSQL kurulumu, 016 dahil eski sürümlerden yükseltme, veri korunumu, geçişin tekrarı, bozuk damgada geri alma, eşzamanlı çalışanlar, yarım kalan paketin kurtarılması, RLS ve denetim zinciri kontrolleri geçti. Kurumlar arası risk ve gösterge erişimi, yönetici sınırı, görev ayrımı, YAML kısıtları ve STIX önizlemesi ayrıca sınandı. Tam güvenlik denetimi yapılmadı.
- Ruff, TypeScript ve Vite başarılı. On dilde 1.460 anahtar kontrol edildi. İzole Chromium testi giriş, Sigma çevirisi, acil durdurma, alarm kanıtı ve 390 piksel taşma kontrolünü geçti. Tüm diller, temalar ve RTL ekranları tek tek doğrulanmadı.
- Windows Docker, nginx ve canlı harici entegrasyon denemeleri yapılmadı. Mevcut V12 ve Phase 3 kurulumlarına dokunulmadı. Bağımsız gerçek müşteri verisiyle saha doğrulaması, TAXII, tüm Sigma dilinin desteği, kapsamlı ATT&CK teknik testleri, öğrenme dondurma ve kalıcı işlem imleci açık konulardır.

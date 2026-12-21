# Tehdit modeli (özet, STRIDE)

## Varlıklar
Güvenlik telemetrisi, alarm ve vakalar, kullanıcı hesapları ve oturumlar, log alım anahtarları, denetim kaydı, kurum sınırları.

## Güven sınırları
Tarayıcı ↔ nginx ↔ API; log gönderen sistemler ↔ `/api/ingest`; API/worker ↔ PostgreSQL (`shield` rolü, RLS); worker ↔ dış webhook/SMTP (varsayılan kapalı); operatör ↔ sahip rolü (geçiş, bakım).

| Tehdit | Örnek | Önlem | Kalan risk |
|---|---|---|---|
| Sahtecilik | Çalınmış parola veya oturum çerezi | Argon2id, TOTP MFA (kurum düzeyinde zorunlu kılınabilir), HttpOnly/SameSite=Strict çerez, kurum politikasıyla hareketsizlik/üst sınır, oturum listesi ve uzaktan kapatma, hassas işlemlerde yeniden doğrulama, yeni adres bildirimi | MFA isteğe bağlıdır; çalınmış çerez yeniden doğrulama penceresi (10 dk) içinde hassas işlem yapabilir; WebAuthn yok |
| Sahtecilik | Sahte veya yeniden oynatılmış log gönderimi | Kaynağa özel anahtar, kaynak türü bağlama, döndürme, devre dışı bırakma; isteğe bağlı HMAC imza + ±5 dk pencere + tek kullanımlık imza; gelecekteki zaman damgalarının reddi | İmza zorunlu değilse anahtar sızıntısı sahte veriye izin verir; HMAC anahtarı veritabanındaki anahtar özetinden türetilir |
| Kurcalama | Denetim kaydını silme | Uygulama rolüne yalnız SELECT/INSERT | Kurum başına hash zinciri değişikliği ve aradan silmeyi tespit eder; sahip rolü zinciri yeniden hesaplayabilir, bu yüzden zincir başı dışarıda saklanmalı |
| İnkâr | Yönetici işlemini inkâr | Aktör, IP, istek kimliği, önce/sonra kaydı | — |
| Bilgi ifşası | Başka kurumun verisini okuma (IDOR) | PostgreSQL RLS, bağlamsız bağlantı = 0 satır, RLS dışı tablolarda açık süzme, PG yalıtım testleri | RLS yapılandırma hatası; yeni tablolar TENANT listesine eklenmeli |
| Bilgi ifşası | SSRF ile iç ağa istek | Webhook: yalnız HTTPS/443, genel IP, gönderimden önce yeniden çözümleme, yönlendirme izlenmez | DNS yeniden bağlama penceresi kısa ama sıfır değil |
| Bilgi ifşası | Enjeksiyon | Tüm sorgular parametreli; avda ham SQL yok; kurallar bildirimsel; CSV formül koruması | — |
| Hizmet reddi | Büyük/çok sayıda istek | IP başına 240 istek/dk, giriş sınırı, gövde sınırları (16 KiB / 1 MiB), av aralığı ≤ 366 gün, CSV ≤ 10k satır | Dağıtık saldırıya karşı dış katman gerekir |
| Yetki yükseltme | Viewer'ın yazma uç noktası çağırması | Merkezi rol tablosu, eşleşmeyen uç nokta yalnız Admin | — |
| Yetki yükseltme | Playbook ile komut çalıştırma | Sabit adım sözlüğü, keyfi komut yok, yıkıcı eylemlere onay | — |
| Kurcalama | Kanıt dosyasını değiştirme | SHA-256 kayıt anında hesaplanır, indirmede doğrulanır; uygulama rolü içerik ve hash sütunlarını güncelleyemez (yalnız silme işareti); erişim geçmişi | Sahip rolü her ikisini birlikte değiştirebilir; dış zaman damgası yok |
| Bilgi ifşası | Kanıt dosyasının tarayıcıda çalışması (XSS) | Her zaman `application/octet-stream` + `attachment` + `nosniff` + `CSP sandbox`; sunucu dosyayı ayrıştırmaz veya çalıştırmaz | İndiren analistin kendi makinesindeki davranışı |
| Bilgi ifşası | Metriklerde kiracı veya kişisel veri | Etiketler yalnız rota şablonu, durum sınıfı, kural adı (özel kurallar tek etikette), servis türü; belirteç yalnız metrik uç noktasını açar | Toplam sayılar platform genelinde görünür (belirteç sahibine) |
| Yetki yükseltme | Aynı kişinin hem isteyip hem onaylaması | İsteğe bağlı görevler ayrılığı, onay süresi | Varsayılan kapalıdır (geriye uyum); tek yöneticili kurumda uygulanamaz |
| Hizmet reddi | Kuyruğu doldurma | Kurum başına kuyruk sınırı (503 + Retry-After), satır/gövde sınırları, worker kiraları ve ölü mektup | Sınır kurum başınadır; çok kurumlu saldırı için dış katman gerekir |
| Kurcalama | Gizli anahtar sızıntısı (`data_key`) | Anahtar ayrı birimde 0400; TOTP anahtarları Fernet ile şifreli | Veritabanı ve anahtar birlikte ele geçirilirse koruma yok; anahtar döndürme aracı yok |

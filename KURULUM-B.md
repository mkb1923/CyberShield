# CyberShield B

## Yükseltme
Mevcut Compose proje adını docker compose ls ile kontrol edin. Aynı projeyi, .env dosyasını ve birimleri koruyun. Boş bir dizinin adıyla başlatmak farklı bir veritabanı açabilir. Yeni kodu ayrı dizinde açın, COMPOSE_PROJECT_NAME değişkenine mevcut adı atayın. Önce docker compose ps ile db kimliğini doğrulayın. down -v kullanmayın.

Python 3.12 ile python backup.py backup once.dump çalıştırın. Başarısız veya kısmi dosyayı kullanmayın. python backup.py restore once.dump yalnızca güvenilir arşivi aynı PostgreSQL kümesinde rastgele yeni veritabanına yükler, adını ve sayımları gösterir. Üretim veritabanını değiştirmez. Test kopyasını ve yedeği koruyun. TOTP anahtarları veritabanında açık biçimde saklanır. Yedekleri şifreli alanda tutun. Tam felaket kurtarma için owner ve client anahtar birimleri ile roller de gereklidir.

## HTTPS
Docker Compose 2.24.4+ ve alan adınıza uygun tam sertifika zincirini tls/fullchain.pem, özel anahtarı tls/privkey.pem olarak hazırlayın. .env içinde TLS_ORIGIN değerini tarayıcıdaki https kökenine ayarlayın (sonunda eğik çizgi yok). Aşağıdaki komutlar HTTP portunu 443 ile değiştirir. Sonraki işlemlerde aynı iki dosyayı kullanın.

    docker compose -f compose.yaml -f compose.tls.yaml config --quiet
    docker compose -f compose.yaml -f compose.tls.yaml up -d --build
    docker compose -f compose.yaml -f compose.tls.yaml ps -a

migrate 008 ek tablosunu oluşturur. migrate çıkış kodunu ve eski kayıtları kontrol edin. TLS etkinleşmeden TOTP kurmayın. Kullanıcı menüsünde TOTP kur ile mevcut parolayı girin. Anahtarı doğrulayıcıya ekleyip altı rakamlı kodu doğrulayın. Saat eşitlemesi gerekir. Kod 30 saniye geçerli ve tek kullanımlık. Kurtarma kodu ve kullanıcı tarafından sıfırlama yok.

## Ajan
Her kaynak için ayrı, erişimi kısıtlı kalıcı SQLite yolu ve tek süreç kullanın. TOKEN ortam değişkenine ilgili türün alım anahtarını, ZONE değişkenine gerekiyorsa IANA saat dilimini verin. Anahtarları süre dolmadan yenileyin.

    python agent.py https://SUNUCU linux /var/log/auth.log linux.sqlite
    python agent.py https://SUNUCU nginx /var/log/nginx/access.log nginx.sqlite
    python agent.py https://SUNUCU windows event:Security security.sqlite

Windows için kanal okuma yetkisi gerekir. Dosyalar UTF-8 ve satır sonlu olmalı. İlk kullanım baştan okur. Hizmet yöneticisiyle yeniden başlatılabilir. İmleç ve satır aynı işlemde kaydedilir. API onayı kaybolursa tekrar oluşabilir. Disk dolması, okunmadan dönen dosya, temizlenen olay kanalı ve API sınırını aşan satırlar izlenmelidir. Hatalı satır kuyruğu durdurabilir.

## Yönetim
python import_ips.py zararli.txt guvenilen.txt çıktısını inceleyip .env içine iki değişken olarak aktarın. Her satır tek IP, # yorum. worker yeniden oluşturulunca yeni analizlerde uygulanır. Güvenilen önceliklidir. Nginx mevcut zaman penceresinde 5 erişim reddi, 8 farklı reddedilen veya bulunamayan yol ve hassas yolları izler. ATT&CK etiketleri inceleme önerisidir. Tek başına IP eşleşmesi teknik kanıtlamaz.

ALERT_WEBHOOK boşken gönderim yok. HTTPS adresi verilirse insights mevcut kritik alarmları da sırayla iletir. JSON alanları id, rule, score. Redis kaybında tekrar olabilir. Alıcı id ile tekilleştirmeli. Sistem sağlığı 30 saniyede bir yenilenir. Daha önce veri göndermiş türlerde 15 dakika sessizlik uyarısı vardır. Aynı türdeki cihazları ayrı izlemez.

## Testler
Kök dizinde python -m unittest test_agent, backend içinde python -m pytest -q, frontend içinde npm ci ve npm run build. Docker kabul testi için yalnızca ayrı test projesinde tests/e2e/run.sh kullanın.

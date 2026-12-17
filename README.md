# CyberShield

Docker Compose v2 ile bu dizinde çalıştırın.

```sh
docker compose up -d --build
docker compose exec api python -m app.bootstrap
```

İlk çalıştırmada servislerin hazır olmasını bekleyin. Bootstrap yalnızca boş kullanıcı tablosunda çalışır. Kullanıcı adı 3–50 karakter (ASCII harf, rakam, nokta, tire, alt çizgi), parola 12–128 karakterdir. Parolayı terminalde iki defa girin. Ardından [CyberShield](http://localhost:8080) adresini açın. İlk kurulumdan sonra normal başlatma için `docker compose up` yeterlidir.

Web yalnız yerel makinede 8080 portunda yayınlanır. Adresi değiştirirseniz ORIGIN değerini tarayıcı kökeniyle birebir eşleştirin. Dış erişim öncesinde TLS sonlandırması ve güvenilen vekil IP yapılandırması gerekir. API portunu doğrudan yayınlamayın. Veritabanı parolaları ilk açılışta üretilir. data, owner ve client birimlerini birlikte koruyun. Birimleri silmek verileri ve anahtarları kaybettirir.

Admin kullanıcı ekler, hesabı kapatır, rol ve parola değiştirir, denetim geçmişini okur ve saklama gününü ayarlar. Kullanıcı geçmişini korumak için hesaplar devre dışı bırakılır. Analyst ve Viewer logları ve alarmları okuyabilir, kendi oturumlarını kapatabilir. Oturum süresi 15 dakika, IP başına dakikada 10 giriş ve toplam 240 API isteği sınırı vardır. Denetim tablosu uygulama rolüne yalnız SELECT ve INSERT verir. Veritabanı sahibi ayrı tutulur.

## Kontroller

Python 3.12 sanal ortamında backend dizininde `pip install -r dev.txt`, `ruff check .`, `ruff format --check .` ve `python -m pytest -q` çalıştırın. Frontend dizininde Node 22 ile `npm ci` ve `npm run build` kullanın. CI ayrıca tek kullanımlık temiz Compose ortamında PostgreSQL yetkilerini ve HTTP oturumunu doğrular. compose_check.py geçici yönetici oluşturduğu için gerçek verilerle çalıştırılmamalıdır.

Log alımı, süreli temizleme ve kural tabanlı tespit etkindir. Tehditler bölümünde alarmları yenileyebilirsiniz. Aşama planı PROGRESS.md içindedir.

## Windows Security alımı

PowerShell 7 ile Security günlüğünü okuma yetkisi olan bir oturumda çalıştırın. Oluşan UTF-8 dosyayı windows türünde yükleyin. Her satır tek olaydır.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 2000 |
  ForEach-Object {
    $_ | Select-Object Id,MachineName,@{n='TimeCreated';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Properties |
      ConvertTo-Json -Depth 4 -Compress
  } | Set-Content -Encoding utf8NoBOM security.jsonl
~~~

1 MiB sınırı aşılırsa MaxEvents değerini düşürün.


## 006 sürümünden yükseltme

Önce PostgreSQL yedeği alın. Mevcut Compose proje adını ve birimlerini koruyun. Yazma işlemlerini durdurmak için aynı dizinde aşağıdaki komutları çalıştırın.

```sh
docker compose stop web api worker insights
docker compose up -d --build
docker compose logs migrate
```

007 geçişi kayıtlı konum ve itibar verilerini koruyup bulguları zaman sırasıyla yeniden üretir. Bağlı alarmların puan ve önem derecesini günceller. Tek işlemde çalışır. Büyük geçmişte süre ve bellek gereksinimi artar. Geçişin başarıyla bitmesini bekleyin. Kalıcı birimleri silmeyin.

## Uçtan uca doğrulama

Linux, Bash, Docker Compose v2, Node 22 ve boş 8080 portu gerekir. Proje kökünden çalıştırın.

```sh
npm install --no-save --prefix tests/e2e playwright@1.56.1
tests/e2e/node_modules/.bin/playwright install --with-deps chromium
bash tests/e2e/run.sh
```

Betik ayrı bir Compose projesi oluşturur ve çıkışta yalnızca test projesinin birimlerini temizler. PostgreSQL 16 izinlerini, Redis 7 erişimini ve Nginx üzerinden oturumu sınar. Chromium 1440 px genişlikte menüyü ölçer. Sentetik SSH kayıtlarını gerçek API’ye gönderir. İstek başlangıcından alarm ve vaka bağlantısının canlı panelde görünmesine kadar 10 saniye sınırı uygular.

GitHub Actions her push ve pull request için Python testlerini, Ruff kontrollerini, arayüz derlemesini ve Compose testini çalıştırır. v ile başlayan sürüm etiketlerinde başarılı denetimlerden sonra kurulum dosyalarını CyberShield adıyla paketler. Üretim ortamına otomatik kurulum yapılmaz.

## Bölüm A · Güvenlik paneli

Mevcut kurulumda aynı Compose projesini, .env dosyasını ve birimleri koruyun. Güncellenen kaynakları aynı proje dizinine aktardıktan sonra çalışan veritabanı ve Redis ile yalnızca web ve API servislerini yeniden oluşturabilirsiniz.

```sh
docker compose up -d --no-deps --build api web
```

Önem kartları alarm listesini filtreler. Bir sütun başlığı sıralama yönünü değiştirir. Satırı veya alarm numarasını seçerek ayrıntıları açın. Esc paneli kapatır. Tehditler ekranında sıralama yüklenmiş kayıtlarla sınırlıdır. Vaka yönetimi için Vakalar sayfasında satırı açın.

Harita açık vakalarla ilişkili en yüksek puanlı beş IP’yi gösterir. Yerel IP_FEED içinde location alanına iki veya üç harfli ülke kodu girin. Harita, kayıtlı analiz verisini kullanır. Ülke işareti IP’nin kesin koordinatını göstermez. Eşleşmeyen kaynaklar listede kalır. IP_FEED değişiklikleri yeni analizlerde geçerlidir.

Ülke sınırları [Natural Earth 1:110m Admin 0 Countries](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_admin_0_countries.geojson) verisinden üretilmiştir. Düşük çözünürlük nedeniyle bazı küçük ülkeler yer almaz. Harita uygulama paketindedir ve tarayıcı dış konum servisine istek göndermez.

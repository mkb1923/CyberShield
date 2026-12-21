# İşletim kılavuzu

## V12

### Yükseltme ve izleme

1. Veritabanı yedeğini ayrı bir ortamda geri yükleyerek sınayın. 015 kurulu V11 üzerinde önce yazan servisleri duraklatın. V12 imajlarını oluşturun. `docker compose run --rm migrate` ile 016'yı bir kez uygulayın. Geçiş STIX geçmiş tablosunu, indeksini ve zorunlu kurum politikalarını ekler. Geriye geçiş betiği yoktur. Geri dönüş gerekirse önce yedeği ayrı bir veritabanına yükleyin ve sayımları doğrulayın.
2. `docker compose --profile monitoring config --quiet` ardından `docker compose --profile monitoring up -d --build` kullanın. API hazır olmadan trafiği yönlendirmeyin. `GET /api/livez` işlem canlılığını, `GET /api/health` veritabanı ile Redis bağlantısını, `GET /api/ready` Redis ve gerekli veritabanı nesnelerini kontrol eder. Hazırlık başarısız olursa HTTP 503 döner. Worker ve insights sinyallerini yetkili `/api/health/details` üzerinden ayrıca kontrol edin.
3. İzleme profilinde Prometheus, mevcut belirteçle `/api/metrics` okur. `cybershield_queue_depth` bekleyen parti sayısıdır. `cybershield_ingest_lag_seconds` bekleyen veya işlenen en eski partinin alınmasından beri geçen süredir. Beş dakika boyunca 300 saniyeyi aşarsa worker kalp atışlarını, kiraları, başarısız partileri ve disk gecikmesini inceleyin. `cybershield_rollup_age_seconds` en eski kurum güncellemesinin yaşıdır. Trafiksiz kurumlar için yükselebilir. `cybershield_rollup_stale_orgs` ve ilgili kurumda `GET /api/rollups?range=24h` sonucuyla birlikte değerlendirin. Uyumsuzluk sürerse yönetici olarak `POST /api/rollups/rebuild` kullanın. Tam sayımı tekrar kontrol edin.

### OIDC ve imza anahtarları

Varsayılan kurulumda SSO ve imzalı dışa aktarım kapalıdır. İkisini etkinleştirmek için `CS_OIDC_FILE` ve `CS_AUDIT_SIGNING_KEY` değişkenlerine depo dışında bulunan dosyaların mutlak yollarını verin. Dosyaları yalnızca işletmen ve konteyner UID 10001 okuyabilsin. `ORIGIN` değerini HTTPS kök adresine ayarlayın. Sağlayıcıda tam olarak `ORIGIN/oidc/callback` adresini tanımlayın. Aşağıdaki JSON alanlarını gerçek değerlerle değiştirin. Parolaları depoya veya komut geçmişine eklemeyin.

```json
{
  "issuer": "https://idp.example.org",
  "authorize": "https://idp.example.org/authorize",
  "token": "https://idp.example.org/token",
  "client_id": "shield",
  "secret": "<istemci sırrı>",
  "public_key": "<sağlayıcının en az 2048 bit RSA açık anahtarı, PEM>",
  "org": 1,
  "tenant": "acme",
  "subjects": {"<sabit sub>": "<mevcut kullanıcı UUID>"},
  "roles": {"soc-admin": "Admin", "soc-reader": "Viewer", "soc-analyst": "Analyst"},
  "local_login": true
}
```

`docker compose -f compose.yaml -f compose.enterprise.yaml --profile monitoring up -d --build` iki dosyayı yalnız API'ye bağlar. Tek özelliği etkinleştirmek için bu ek yapılandırmanın yalnız ilgili dosya ve ortam değişkenini kullanın. Sağlayıcı Authorization Code, S256 PKCE, client_secret_basic, RS256, tek audience ve auth_time, nonce, sub, tenant, role taleplerini desteklemelidir. Hesabı ve üyeliği önceden açın. Rol birebir eşleşir. Platform yöneticisine SSO verilmez. Yerel MFA etkinse ikinci adım gerekir. SSO oturumunun sonu, belirteç süresi ile kurum sınırının erken olanıdır. Yeniden doğrulama tam girişle yapılır. SSO oturumunda kurum değiştirilmez.

Yerel parola girişini kapatmadan önce ikinci bir yöneticiyle SSO ve MFA'yı deneyin. `local_login=false` ilgili kurumun yerel oturumlarına da uygulanır. Kilitlenme halinde yetkili işletmen dosyada bu değeri geri açıp API'yi yeniden oluşturmalıdır. Tek sağlayıcı anahtarı sabittir. Anahtar değişiminde açık anahtarı güvenilir kanaldan doğrulayın, dosyayı değiştirin ve API'yi yeniden oluşturun. Eski SSO oturumları yenilenmelidir.

### Denetim paketi

İmza için sağlayıcının RSA anahtarından ayrı Ed25519 anahtarı gerekir. Yeni, boş, erişimi kısıtlanmış bir anahtar dizininde bir kez çalıştırın.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out audit-private.pem
openssl pkey -in audit-private.pem -pubout -out audit-public.pem
```

Açık anahtarı ayrı, güvenilir kanaldan doğrulayıcıya aktarın. Önce yönetici olarak `GET /api/audit/verify` veya işletmen olarak `python -m app.maintenance audit-verify` kullanın. `GET /api/audit/bundle` o kurumun kayıtlarını indirir. Baytları yeniden biçimlendirmeyin. Çevrimdışı ortamda Python ve cryptography kurulu olmalıdır. Bağımsız çalıştırmak için backend dizininden aşağıdaki komutu kullanın.

```sh
python app/audit_bundle.py audit.json --public-key audit-public.pem --org 1
```

Başarısız çıkışta arşivi kullanmayın. Sıra ve zincir başını önceki bağımsız arşivle karşılaştırın. İmza paketin güncel olduğunu kanıtlamaz. Eski anahtarları doğrulama için saklayın ve imzalı başları ayrı depoda tarihleyin. 50 bin kayıt veya 32 MiB aşılırsa dışa aktarım 413 döner. Sınırı aşmamak için delilleri silmeyin.

### STIX 2.1

Yönetici oturumuyla aynı origin ve X-CSRF başlığını kullanarak `POST /api/intel/stix` gövdesinde STIX JSON paketi gönderin. `GET /api/intel/stix/{bundle-id}` saklanan paketi verir. Dört tür desteklenir. indicator, malware, attack-pattern ve relationship nesnelerinde UUIDv4 ve 2.1 gerekir. İlişki uçları aynı pakette yer almalıdır. En çok 500 nesne ve 1 MiB. Tek eşitlik kalıplarında ipv4-addr:value, ipv6-addr:value, domain-name:value, url:value ve user-account:account_login kabul edilir. Bunlar mevcut IP, metin ve hesap kurallarını kullanır. İçeriği doğrulanmış IOC olarak yüklemeden önce kaynağı değerlendirin. Yeni sürümde revoked=true eski eşleşmeyi kapatır. Eski veya çelişen sürümler 409, desteklenmeyen kalıplar 422 döner. Gelecekte başlayacak göstergeler için etkinleşme zamanında tekrar yükleme gerekir.

## Günlük denetimler

- **System** sayfası: veritabanı ve Redis gecikmesi, worker ve insights sinyalleri, kuyruk derinliği, istek hızı, p95 gecikme, 5xx oranı.
- `docker compose ps`: api, worker, insights ve web konteynerlerinin sağlık durumu. Worker ve insights için sağlık denetimi `python -m app.healthcheck <servis> <saniye>` komutuyla heartbeat tablosunu okur.
- **Response** sayfası: onay bekleyen eylemler.

## İzleme

```sh
# Canlılık (oturumsuz, ayrıntısız)
curl -fsS http://localhost:8080/api/health

# Prometheus metrikleri (Admin oturumu gerekir)
curl -fsS -b "sid=<çerez>" http://localhost:8080/api/metrics
```

Önemli metrikler:

- `cybershield_up`: veritabanı ve Redis erişilebilir mi?
- `cybershield_db_latency_ms`
- `cybershield_queue_batches{state="queued|failed"}`
- `cybershield_requests_total`
- `cybershield_request_errors_total`
- `cybershield_request_p95_ms`
- `cybershield_service_up{service="worker|insights"}`

Metrikler süreç içinde tutulur ve API yeniden başlatılınca sıfırlanır.

Loglar stdout'a JSON satırları olarak yazılır. Her erişim satırında `request_id`, `method`, `route`, `status`, `ms` ve `actor` alanları bulunur. Bir hatayı izlemek için kullanıcının gördüğü istek kimliğini arayın:

```sh
docker compose logs api | grep '"request_id": "<kimlik>"'
```

## Yedekleme

```sh
docker compose exec -T db sh -c 'pg_dump -U postgres -Fc shield' > shield-$(date +%F).dump
```

- Yedeği şifreli ve sistem dışındaki bir konumda saklayın.
- `owner` ve `client` birimleri veritabanı parolalarını içerir. Tam kurtarma için bu birimleri de yedekleyin:

  ```sh
  docker run --rm -v cybershield_owner:/o -v cybershield_client:/c -v "$PWD":/b alpine tar czf /b/keys.tgz /o /c
  ```

## Geri yükleme

```sh
docker compose stop web api worker insights
docker compose exec -T db sh -c 'pg_restore -U postgres -d shield --clean --if-exists' < shield-YYYY-MM-DD.dump
docker compose up -d
```

Geri yüklemeyi düzenli aralıklarla, ayrı bir Compose projesinde deneyin (`COMPOSE_PROJECT_NAME=restoretest`).

## Başarısız alım partileri

Worker başarısız işleri sınırlı sayıda kendisi yeniden dener. Denemeleri tükenen bir parti, Admin tarafından `POST /api/batches/{id}/retry` uç noktasıyla yeniden kuyruğa alınabilir. Aynı işlem Logs sayfasında başarısız satırdaki "İşi yeniden dene" düğmesiyle de yapılabilir. İşlenmiş satırlar tekrar yazılmaz.

## Denetim kaydı bütünlüğü

Denetim kaydı kurum başına SHA-256 hash zinciridir. Her satırın hash'i bir önceki satırın hash'ini içerir; zinciri bir veritabanı tetikleyicisi tutar.

- Arayüz: Settings → Denetim → "Bütünlüğü doğrula" (Admin, yalnız kendi kurumu).
- Komut satırı, tüm kurumlar: `docker compose run --rm migrate python -m app.maintenance audit-verify`. Çıktı her kurumun zincir başı hash'ini yazar.
- Zincir başı hash'lerini düzenli olarak (örneğin günlük) veritabanı dışında, ayrı yetkili bir yere kaydedin. Veritabanı sahibi rolü zinciri baştan hesaplayabileceği için, dışarıda saklanan bir baş hash bu tür bir yeniden yazmayı ortaya çıkarır.
- Saklama (`audit-retention --apply`) yalnız zincirin başındaki eski kayıtları siler; doğrulama kalan kayıtlarla devam eder. Aradan silinen veya değiştirilen bir kayıt `broken_at` ile bildirilir.

## Toplu varlık içe aktarma

Assets → "CSV içe aktar" (Admin) veya `POST /api/assets/import`. En fazla 1 MiB ve 2000 satır. Tüm satırlar doğrulanır; tek bir geçersiz satır varsa hiçbir şey yazılmaz ve hatalı satırlar listelenir. Mevcut varlıklar varsayılan olarak değiştirilmez; `?update=true` ile güncellenir. Etiketler `;` ile ayrılır.

## Yanıt eylemleri

- Dry-run modu Response sayfasından kapatılabilir. Kapatma işlemi onay ister.
- Onaylanan IP kısıtlamaları `GET /api/response/blocklist` adresinden düz metin olarak alınır. Bu listeyi güvenlik duvarına aktarmak operatörün görevidir. CyberShield dış sistemlere bağlanmaz.
- Her eylem geri alınabilir. Geri alma, kısıtlamayı listeden çıkarır ve geçmişe kayıt düşer.

## Ölçekleme notları

Mevcut sürüm tek API ve tek worker için tasarlanmış ve bu yapıda test edilmiştir. Worker partileri `SKIP LOCKED` ile aldığı için birden çok worker'ın çalışması teknik olarak mümkündür. Ancak tespit pencereleri ve korelasyon için eşzamanlılık testi yapılmamıştır.

## Bilinen ortam sorunları

- **Kurumsal TLS vekili:** `docker compose build` sırasında `pip` veya `npm` adımı `CERTIFICATE_VERIFY_FAILED` hatası verebilir. Bu durumda vekilin CA sertifikasını derleme bağlamına ekleyin ya da iç paket aynası kullanın. Dockerfile'larda TLS doğrulamasını kapatmayın.

## Sürüm 10 işletim notları

### Kuyruk ve worker'lar
- Worker sayısı: `docker compose up -d --scale worker=3`. Her worker kira (varsayılan `CS_LEASE_SECONDS=120`) ile toplu iş alır ve 10 sn'de bir heartbeat yazar. Çöken worker'ın işi kira dolunca başka bir worker tarafından 15 sn içinde yeniden kuyruğa alınır.
- `CS_MAX_ATTEMPTS` (3) denemeden sonra toplu iş ölü mektuba (`failed`) düşer; Sistem → İşleme kuyruğu ekranında hata sınıfı görünür, "Yeniden kuyruğa al" ile tekrar denenir.
- `CS_QUEUE_LIMIT` (1000) kurum başına bekleyen toplu iş sınırıdır; aşılınca alım 503 + `Retry-After: 30` döner.
- SIGTERM: worker elindeki toplu işi bitirir (yarım iş hiç işlenmez, tek işlem) ve durur.

### Özet tabloları (rollup)
Panel, olaylar ile özet tabloları eşleştiğinde özetleri, eşleşmediğinde ham sorguyu kullanır (panelin altında kaynak yazar). Yeniden kurmak için `docker compose exec api python -m app.maintenance rollup-rebuild` veya Admin olarak `POST /api/rollups/rebuild`.

### Kimlik bakımı
- `docker compose run --rm migrate python -m app.maintenance mfa-reset KULLANICI` (MFA'yı kaldırır, oturumları kapatır).
- `... revoke-sessions [KULLANICI]` (bir kullanıcının veya herkesin oturumlarını kapatır).
- `client` birimindeki `data_key` dosyasını veritabanı yedeğinden **ayrı** yedekleyin: `docker compose run --rm --entrypoint cat keys /client/data_key` çıktısını güvenli bir kasaya koyun.

### Metrikler
`metrics_token` (`client` birimi) Prometheus kazıması içindir; ayrıntı ve runbook'lar [OBSERVABILITY.md](OBSERVABILITY.md).

### Denetim zinciri
Worker her kurum için günde bir doğrulama yapar ve sonucu `audit_verifications` tablosuna yazar; bozuk zincir yöneticilere kritik bildirim üretir. Sistem ekranında "Şimdi doğrula" elle doğrular.

### Kanıt dosyaları
En fazla 5 MiB, veritabanında saklanır ve yedeğe dahildir. Kaldırma yalnız işaretler (manifest doğrulanabilir kalır); içerik vaka silinince silinir.

### Tanılama
`scripts/diagnose.sh`: servis durumu, sağlık, geçiş sürümü, kuyruk, heartbeat yaşları ve son hatalar (salt okunur).

# Mimari

## Servisler

| Servis | Görev | Notlar |
|---|---|---|
| `keys` | Veritabanı parolalarını ilk açılışta üretir | Tek seferlik. `owner` ve `client` birimlerine yazar. |
| `db` | PostgreSQL 16 | Kalıcı `data` birimi. |
| `redis` | Hız sınırı sayaçları ve `shield:changes` canlı yayın kanalı | Kalıcı veri tutmaz. |
| `migrate` | Alembic geçişleri (001–008), sahip rolüyle | Tek seferlik. Başarısız olursa diğer servisler başlamaz. |
| `api` | FastAPI: REST ve `/api/live` WebSocket | En az yetkili `shield` rolüyle bağlanır. |
| `worker` | Alım partilerini ayrıştırır, tespit, korelasyon ve yanıt politikalarını çalıştırır | 10 sn'de bir heartbeat yazar. Hata olursa üstel bekleme ile yeniden dener. |
| `insights` | Isolation Forest anomali analizi ve anomali alarmları | 30 sn'de bir heartbeat yazar. |
| `web` | nginx: statik React arayüzü ve `/api` ters vekili | Güvenlik başlıklarını ekler. Yalnızca `127.0.0.1:8080` adresinde yayın yapar. |

## Veri akışı

```
log dosyası / API ─▶ /api/ingest ─▶ raw_logs + ingestion_batches (tek işlem)
                                         │
                              worker (FOR UPDATE SKIP LOCKED)
                                         │
                         parsers ─▶ events (UTC, ortak şema)
                                         │
                 detection.detect (kimlik doğrulama kuralları)
                 engine.run (web, istek pencereleri, doldurma, yeni kaynak, IOC)
                                         │
                 raise_alert ─▶ alerts + alert_events + notifications
                                         │
                 risk.assess ─▶ engine.correlate ─▶ incidents (+ incident_history)
                                         │
                 response.evaluate ─▶ response_actions (dry-run / onay bekliyor)
                                         │
                             Redis pub/sub ─▶ /api/live ─▶ arayüz yenilenir
```

`insights` servisi bağımsız çalışır. Yeni olayları saatlik IP kovalarına ayırır, modeli geçmiş kovalarla eğitir ve aykırı bulduğu kovalarda `behavioral_anomaly` alarmı üretir. Bu alarmlar da aynı risk ve korelasyon yolundan geçer.

## Şema

Şema Alembic ile sürümlenir. `schema_v*` modülleri ilgili geçişin anlık görüntüsüdür ve değiştirilmez. Yeni sürümler bu görüntüleri genişletir.

008 geçişiyle gelen değişiklikler:

- **alerts:** `category`, `confidence`, `risk_score`, `context` (risk bileşenleri), `details` (açıklama, kanıt özeti), `detected_at`, `duplicates`.
- **incidents:** `title`, `severity`, `severity_override`, `risk`, `parent` (korelasyon), `resolution`, `verdict`, `created_by`, `kind` (auto/manual), `reopened`, `alert_count`, `closed_at`.
- **ingestion_batches:** `processed`, `idempotency` (benzersiz).
- **settings:** `dry_run`, `protected_networks`.
- **incident_history:** `kind` (status, owner, severity, note, evidence, correlation…).
- **Yeni tablolar:** `assets`, `iocs`, `incident_evidence`, `response_policies`, `response_actions`, `ip_restrictions`, `heartbeats`.

Vaka kimliği, vakanın birincil alarmının kimliğiyle aynıdır. Korelasyonla birleşen vakalar `parent` alanıyla ana vakaya bağlanır.

## Yetki sınırları (veritabanı)

`shield` uygulama rolünün yetkileri şunlarla sınırlıdır:

- Yeni tablolarda yalnızca `SELECT`, `INSERT` ve `UPDATE`.
- `assets` tablosunda ayrıca `DELETE`.
- `audit_log` ve `incident_history` tablolarında yalnızca `SELECT` ve `INSERT`.

Kanıt kaldırma işlemi yumuşaktır: kayıt silinmez, `removed_at` ve `removed_by` alanları doldurulur.

## Ön yüz

React 19, TypeScript ve Vite kullanılır. Grafik kütüphanesi yoktur, grafikler SVG ile çizilir. Sayfalar hash yönlendirmesiyle açılır (`#incidents/42`, `#intel/ip/203.0.113.7`).

- `src/api.ts`: tüm API çağrıları, `useResource` ve tek WebSocket bağlantısı (`useLive`). Yenilemeler en fazla 2 saniyede bir yapılır.
- `src/ui.tsx`: ortak bileşenler. Panel, View (yükleniyor, boş, hata durumları), Pager, onay penceresi ve grafikler.

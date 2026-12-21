# API başvurusu

Tüm uç noktalar `/api` altındadır ve JSON döndürür (rapor ve dışa aktarma uçları hariç).

- Yetki denetimi `backend/app/main.py` içindeki `POLICY` tablosuyla yapılır. Bu tabloda eşleşmeyen her yol yalnızca Admin'e açıktır.
- Yazma istekleri (`POST`, `PUT`, `PATCH`, `DELETE`) `ORIGIN` ile birebir eşleşen bir `Origin` başlığı ve `X-CSRF: 1` başlığı gerektirir. Bearer anahtarla yapılan log alımı bu kuralın dışındadır.
- Her yanıtta `X-Request-ID` başlığı bulunur. İstemci geçerli bir kimlik gönderirse aynı kimlik kullanılır.
- Hatalar `{"detail": ...}` biçiminde döner. Sunucu hataları ayrıca yalnızca `request_id` alanını içerir.

| Yöntem | Yol | En düşük rol | Açıklama |
|---|---|---|---|
| POST | `/api/login` | Herkese açık (hız sınırlı) | Oturum aç |
| GET | `/api/me` | Viewer | Oturumdaki kullanıcı |
| POST | `/api/activity` | Viewer | Oturumu canlı tut |
| POST | `/api/logout` | Viewer | Oturumu kapat |
| GET | `/api/users` | Admin | Kullanıcılar |
| POST | `/api/users` | Admin | Kullanıcılar |
| PATCH | `/api/users/{uid}` | Admin | Kullanıcı güncelle / devre dışı bırak |
| GET | `/api/audit` | Admin | Denetim kaydı (sayfalı) |
| GET | `/api/settings` | Admin | Log saklama ayarı |
| PUT | `/api/settings` | Admin | Log saklama ayarı |
| POST | `/api/keys` | Admin | Log kaynağı anahtarları |
| DELETE | `/api/keys/{key_id}` | Admin | Anahtar iptali |
| POST | `/api/ingest` | Admin oturumu veya log kaynağı anahtarı (Bearer) | Log alımı (?kind=linux|nginx|json|windows, Idempotency-Key) |
| GET | `/api/logs` | Viewer | Olay ve parti listesi |
| GET | `/api/keys` | Admin | Log kaynağı anahtarları |
| GET | `/api/dashboard` | Viewer | Eski özet panel verisi |
| GET | `/api/notifications` | Viewer | Bildirimler |
| POST | `/api/read` | Viewer | Bildirimleri okundu say |
| GET | `/api/live` | Geçerli oturum (WebSocket, Origin denetimi) | Canlı değişiklik akışı |
| GET | `/api/rules` | Admin | Tespit kuralları (sürümlü) |
| PUT | `/api/rules` | Admin | Tespit kuralları (sürümlü) |
| GET | `/api/alerts` | Viewer | Alarmlar (filtreli) |
| GET | `/api/reports/summary` | Viewer | Özet raporları (json|csv|pdf) |
| GET | `/api/insights` | Viewer | Anomali kümeleri ve IP geçmişi |
| GET | `/api/reports` | Viewer | Vaka raporu (csv|pdf) |
| GET | `/api/incidents` | Viewer | Vaka listesi / manuel vaka |
| GET | `/api/incidents/export` | Viewer | Vaka dışa aktarma (csv|json) |
| POST | `/api/incidents` | Analyst | Vaka listesi / manuel vaka |
| GET | `/api/incidents/{iid}` | Viewer | Vaka ayrıntısı / güncelleme |
| PATCH | `/api/incidents/{iid}` | Analyst | Vaka ayrıntısı / güncelleme |
| POST | `/api/incidents/{iid}/evidence` | Analyst | Kanıt ekle |
| DELETE | `/api/incidents/{iid}/evidence/{eid}` | Analyst | Kanıtı kaldır (yumuşak) |
| POST | `/api/incidents/{iid}/alerts` | Analyst | Alarmı vakaya bağla |
| GET | `/api/incidents/{iid}/report` | Viewer | Vaka raporu (json|pdf) |
| GET | `/api/intel/iocs` | Viewer | Göstergeler |
| POST | `/api/intel/iocs` | Analyst | Göstergeler |
| POST | `/api/intel/iocs/{iid}/deactivate` | Analyst | Göstergeyi pasifleştir |
| POST | `/api/intel/reload` | Admin | INTEL_FILE yeniden yükle |
| GET | `/api/intel/sources` | Viewer | İstihbarat kaynakları |
| GET | `/api/intel/ip/{value}` | Viewer | IP bağlamı |
| GET | `/api/intel/mitre` | Viewer | MITRE kapsamı |
| GET | `/api/catalog` | Viewer | Kural kataloğu |
| GET | `/api/assets` | Viewer | Varlık önemi |
| POST | `/api/assets` | Admin | Varlık önemi |
| DELETE | `/api/assets/{aid}` | Admin | Varlığı sil |
| GET | `/api/response/actions` | Viewer | Yanıt geçmişi / eylem talebi |
| POST | `/api/response/actions` | Analyst | Yanıt geçmişi / eylem talebi |
| POST | `/api/response/actions/{aid}/approve` | Admin | Onayla |
| POST | `/api/response/actions/{aid}/reject` | Admin | Reddet |
| POST | `/api/response/actions/{aid}/rollback` | Admin | Geri al |
| GET | `/api/response/policies` | Viewer | Yanıt politikaları |
| PUT | `/api/response/policies/{pid}` | Admin | Politika güncelle |
| GET | `/api/response/settings` | Admin | Dry-run ve korunan ağlar |
| PUT | `/api/response/settings` | Admin | Dry-run ve korunan ağlar |
| GET | `/api/response/blocklist` | Admin | Onaylı IP kısıtlamaları (düz metin) |
| GET | `/api/health` | Herkese açık | Canlılık |
| GET | `/api/health/details` | Viewer | Bileşen sağlığı |
| GET | `/api/metrics` | Admin | Prometheus metrikleri |
| POST | `/api/batches/{bid}/retry` | Admin | Başarısız partiyi yeniden dene |
| GET | `/api/soc/overview` | Viewer | SOC paneli (?range=1h|24h|7d|30d) |
| GET | `/api/alerts/export` | Viewer | Alarm dışa aktarma (csv|json) |

Roller hiyerarşiktir: Viewer < Analyst < Admin.

## Sürüm 9 uç noktaları

| Uç nokta | Rol |
|---|---|
| `GET /api/orgs`, `POST /api/orgs/switch` | Viewer |
| `POST /api/orgs`, `POST /api/orgs/{id}/members` | Platform yöneticisi |
| `GET/POST /api/sources`, `POST /api/sources/{id}/rotate`, `POST /api/sources/{id}/disable` | Okuma: Viewer · yazma: Admin |
| `POST /api/ingest/webhook` | Log kaynağı anahtarı (`json`) |
| `GET /api/assets`, `GET /api/assets/{id}` · `POST/PUT/DELETE /api/assets[/{id}]` | Viewer · Admin |
| `GET /api/hunt/fields`, `POST /api/hunt/search[?format=csv]`, `GET /api/hunt/saved` | Viewer |
| `POST/DELETE /api/hunt/saved[/{id}]`, `POST /api/hunt/incident` | Analyst |
| `GET /api/rules/custom[/{key}]`, `GET /api/rules/stats` · `POST /api/rules/custom/test` | Viewer · Analyst |
| `POST /api/rules/custom`, `/{key}/toggle`, `/{key}/rollback/{v}` | Admin |
| `GET /api/incidents/{id}/workspace`, `GET /api/sla` | Viewer |
| `POST /api/incidents/{id}/(tasks\|comments\|links\|merge\|escalate)`, `PATCH .../tasks/{tid}`, `PATCH .../meta`, `DELETE .../links/{lid}` | Analyst |
| `GET /api/playbooks`, `GET /api/playbooks/runs` · `POST /api/playbooks/{id}/run` | Viewer · Analyst (gerçek çalıştırma Admin) |
| `POST /api/playbooks`, `POST /api/playbooks/runs/{id}/(approve\|cancel\|retry)` | Admin |
| `GET/PUT /api/notifications/prefs` | Viewer |
| `GET/POST /api/notifications/channels`, `.../{id}/toggle`, `POST /api/notifications/retry` | Admin |
| `GET /api/audit?q&actor&category&status&start&end`, `GET /api/audit/export` | Admin |
| `GET /api/audit/verify` (kurumun hash zincirini doğrular; `checked`, `broken_at`, `head`; PostgreSQL dışında 501) | Admin |
| `POST /api/assets/import?update=false` (CSV, ≤1 MiB, ≤2000 satır, hepsi-ya-da-hiçbiri; hata: 422 `detail.rows[{line,error}]`) | Admin |
| `GET /api/compliance` | Viewer |

## Sürüm 10 uç noktaları

Gereken roller ve yeniden doğrulama: [PERMISSIONS.md](PERMISSIONS.md).

| Alan | Uç noktalar |
|---|---|
| Giriş ve MFA | `POST /api/login` (MFA'lı hesapta `{mfa_required, challenge}`), `POST /api/login/mfa`, `GET /api/mfa`, `POST /api/mfa/setup|enable|disable|recovery`, `POST /api/reauth` |
| Oturumlar | `GET /api/sessions`, `DELETE /api/sessions/{sid}`, `POST /api/sessions/revoke-others|revoke-all`, `GET|DELETE /api/users/{id}/sessions`, `DELETE /api/users/{id}/mfa`, `GET|PUT /api/orgs/security`, `POST /api/orgs/sessions/revoke` |
| Kuyruk ve özetler | `GET /api/queue`, `GET /api/rollups?range=24h|7d|30d`, `POST /api/rollups/rebuild` |
| Korelasyon | `GET|PUT /api/correlations/config`, `POST /api/alerts/{id}/suppress`, `GET /api/suppressions`, `DELETE /api/suppressions/{id}`, `GET /api/rules/quality` |
| Bağlayıcılar | `POST /api/ingest?kind=apache|auditd|firewall|vpn|cloudtrail|gcp_audit|app_auth`, `GET /api/connectors`, `GET /api/batches/{id}/errors` |
| İmzalı alım | Başlıklar `X-CS-Timestamp` (unix sn) ve `X-CS-Signature` = hex(HMAC-SHA256(anahtar = hex(SHA-256(alım anahtarı)), mesaj = zaman + "." + gövde)). ±300 sn, her imza bir kez (yeniden oynatma 409). `CS_REQUIRE_SIGNATURE=1` tüm anahtarlı istekler için zorunlu kılar. |
| Metrikler | `GET /api/metrics` (Admin oturumu veya `Authorization: Bearer <metrics_token>`) |
| İnceleme masası | `GET /api/incidents/{id}/graph`, `GET /api/incidents/{id}/handover[?format=md]`, `GET|PUT /api/incidents/{id}/review` |
| Kanıt dosyaları | `POST /api/incidents/{id}/evidence/files?name=&category=&description=` (ham gövde, ≤5 MiB), `GET /api/incidents/{id}/evidence/manifest`, `GET /api/evidence/{id}` (her zaman `application/octet-stream` ek), `GET /api/evidence/{id}/access`, `DELETE /api/evidence/{id}` |
| Yönetişim | `GET|PUT /api/governance`, `GET /api/approvals`, `GET /api/reviews/due`, `GET /api/playbooks/{id}/versions` |
| Denetim | `POST|GET /api/audit/verifications` (PostgreSQL) |
| Uyum | `GET /api/compliance/workspace`, `PUT /api/compliance/controls/{id}`, `POST /api/compliance/controls/{id}/tasks`, `PATCH /api/compliance/tasks/{id}`, `GET /api/compliance/export?format=csv|md` |

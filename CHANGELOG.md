# Changelog / Değişiklik günlüğü

## 13.0.0 (2026-12-21)

English entry; earlier entries are in Turkish. Full notes: docs/RELEASE_NOTES_V13.md.

- Explainable contextual scoring for authentication alerts (signed, stored factors; `context_scoring` rule setting).
- Long-window authentication pressure dimensions (account, source, host) and OpenVPN sign-ins as authentication.
- Frozen V13 evaluation corpus and runner (`backend/lab/scenarios_v2.py`, `evaluate_v2.py`); results in docs/EVALUATION.md.
- Backup/restore scripts with matching keys for bash and PowerShell; restore only into new projects.
- Fixed: login HTTP 500 from a new address; proxy body limits below API limits; insights/worker deadlock under load; worker throughput regression; correlation cost for entities without alerts.
- `auth_pressure` mapped to ATT&CK T1110; docs/ATTACK_COVERAGE.md.
- 321 English interface strings corrected; layout fixes found in browser checks.
- English README, architecture with Mermaid diagrams, Windows upgrade rehearsal guide, backup/DR guide, security and contribution guides, issue/PR templates, Dependabot.
- Version 13.0.0; nginx 1.28-alpine base image.

## 12.0.2 (2026-12-21)

- Migration 010 audit hash fonksiyonunu bileşik satır parametresi yerine skaler alanlar kullanacak şekilde düzeltti. PostgreSQL 16 temiz yükseltme ve önceden audit satırı bulunan 009 yükseltmesi doğrulandı.

## 12.0.1 (2026-12-21)

- Düzeltilmiş 010 PostgreSQL geçişinde bileşik audit kaydı alan erişimi. Temiz kurulum ve önceden audit kaydı içeren 009 → 016 yükseltmesi doğrulandı.

## 12.0.0 (2026-12-21)

- SOC kısmi saat ve hesap geçmişi sorguları hızlandı. PostgreSQL 016 yeni STIX tablosunu ve zorunlu RLS politikasını kurar.
- İsteğe bağlı OIDC, yerel MFA, kurum ve rol eşleştirmesi, imzalı denetim paketleri ve çevrimdışı doğrulama eklendi.
- STIX 2.1 paketleri, alım sınırları, Git geçmişi taraması, hazır olma denetimi ve Prometheus gecikme ölçümleri eklendi. Kurulum ve sınırlamalar için docs/OPERATIONS.md bölüm V12'ye bakın.

## 11.0.0 (2026-12-21)

- SOC paneli için sorgular birleştirildi. Kısmi saatlerde aynı IP'nin iki kez sayılması düzeltildi.
- PostgreSQL alımı ve artımlı özet yazımı toplu hale getirildi. Yeni ağ tespiti giriş geçmişini parti başına tek sorguda okuyor.
- Alembic 015 tazelik sayacını aynı işlemde günceller. Uygulamadan önce geçişi çalıştırın. İlk sayım sırasında olay yazımları bekler.

## 10.0.0 (2026-12-20)

### Eklenenler
- Kimlik (geçiş 011): TOTP MFA (Fernet ile şifreli anahtar, tek kullanımlık adım), SHA-256 kurtarma kodları, iki adımlı giriş, kurum MFA zorunluluğu, oturum listesi/kapatma (kendi, üye, kurum, platform), kurum oturum süresi politikası, hassas işlemlerde 10 dakikalık yeniden doğrulama, yeni adresten giriş bildirimi, `app.maintenance mfa-reset` ve `revoke-sessions`.
- Kuyruk: kira (lease) ile `SKIP LOCKED` sahiplenme, kira yenileme, süresi dolan kiraların kurtarılması, üstel bekleme, ölü mektup ve hata sınıfı, kira kaybında geri alma, kurum başına advisory lock, SIGTERM ile düzgün kapanma, kurum başına kuyruk sınırı (503 + Retry-After), `GET /api/queue` ve kuyruk ekranı.
- SOC özet tabloları (geçiş 012): saatlik olay/IP/varlık rollup'ları, tazelik denetimi ve ham sorguya geri dönüş, `/api/rollups`, `app.maintenance rollup-rebuild`.
- Korelasyon V4 (geçiş 013, varsayılan kapalı), alarm bastırma, `/api/rules/quality`.
- Bağlayıcılar: `apache`, `auditd`, `firewall`, `vpn`, `cloudtrail`, `gcp_audit`, `app_auth`; `samples/connectors/`, saat kayması sınırı, `/api/connectors`, `/api/batches/{id}/errors`, isteğe bağlı HMAC imzalı alım ve tekrar oynatma engeli.
- Gözlemlenebilirlik: Redis'te paylaşılan HTTP sayaçları ve gecikme histogramı, heartbeat'ten worker sayaçları, kuyruk/alım/dedektör/rollup göstergeleri, Prometheus kazıma belirteci, `--profile monitoring` (Prometheus + Grafana), `docs/OBSERVABILITY.md`.
- İnceleme masası, kanıt deposu ve yönetişim (geçiş 014): kanıta dayalı varlık ilişki grafiği, devir özeti (JSON/Markdown), olay sonrası inceleme, SHA-256'lı kanıt dosyaları + erişim geçmişi + manifest, görevler ayrılığı, onay süresi, onay kutusu, playbook sürümleri, gözden geçirme takvimi, günlük zamanlanmış denetim zinciri doğrulaması ve geçmişi, uyum çalışma alanı (sahip, durum, tarih, kanıt, görevler, CSV/Markdown), gizlilik (KVKK/GDPR) eşlemeleri.
- Arayüz: Güvenlik ayarları, MFA giriş adımı, yeniden doğrulama penceresi, kuyruk ekranı, inceleme masası, onay kutusu, uyum çalışma alanı, korelasyon ayarları, bağlayıcı kataloğu, doğrulama geçmişi; hepsi yapılandırılmış TR/EN anahtarlarıyla.
- `scripts/start.sh`, `scripts/diagnose.sh`, `docs/IDENTITY.md`, `docs/PERMISSIONS.md`.

### Değişenler
- Kimliği doğrulanmış uç noktalarda yanlış parola/kod 422 döner (401 oturumu düşürüyordu).
- Bağlayıcı türlerinde gelecekteki zaman damgaları (varsayılan 300 sn üstü) satır hatasıdır; yerleşik türler `CS_STRICT_TIME=1` ile aynı denetimi alır.
- Uyum eşlemesi MFA, kanıt bütünlüğü ve zamanlanmış doğrulamayı yansıtacak şekilde güncellendi.

### Testler
- 199 geçti (PostgreSQL ile); V9.1'in 132 testi değiştirilmeden geçiyor.

### Düzeltilenler
- 012 geri doldurması sahip rolüyle RLS'yi atladığı için tüm kurumların olaylarını son kuruma sayıyordu; açık `org_id` filtresi ve regresyon testi eklendi.

## 9.1.0 (2026-12-20)

### Eklenenler
- Denetim kaydı için kurum başına SHA-256 hash zinciri (geçiş 010, veritabanı tetikleyicisi), `GET /api/audit/verify`, `app.maintenance audit-verify` ve arayüzde "Bütünlüğü doğrula".
- Playbook düzenleyici ekranı (adımlar, onay adımı, kuru çalıştırma).
- CSV ile toplu varlık içe aktarma (`POST /api/assets/import`, hepsi-ya-da-hiçbiri doğrulama, varsayılan olarak üzerine yazmaz).
- SOC panelinde SLA ve analist iş yükü kartları (`/api/sla` içinde `workload`).
- İngilizce arayüz (sözlük tabanlı; dil seçimi tarayıcıda saklanır).

### Değişenler
- SOC paneli sorgusu: başlık sayıları tek taramada; aynı ortamda 100k olayda p95 ~486 ms → ~258 ms.
- Uyum eşlemesinde denetim kontrolü "Uygulandı" oldu.

### Testler
- 132 geçti (PostgreSQL ile). Yeni: hash zinciri kurcalama/silme tespiti, CSV içe aktarma, SLA iş yükü toplamları.

## 9.0.0 (2026-12-20)

### Eklenenler
- Kurumlar ve üyelikler; PostgreSQL satır düzeyi güvenliğiyle kurum yalıtımı (`FORCE RLS`, bağlamsız bağlantı hiçbir satır görmez); kurum değiştirme; platform yöneticisi.
- Varlık envanteri (kategori, OS, kritiklik, sahip, ortam, etiket, son görülme, risk, durum, zaman çizelgesi).
- ML gerektirmeyen davranış analitiği: olağandışı saatte giriş, hesap hacmi, yetki değişikliği, yönetim kurcalama, servis kurulumu, varlıkta çoklu tehdit.
- Bildirimsel özel tespit kuralları: sürüm, geri alma, sentetik test, etkinleştirme; yerleşik kuralları kapatma; kural etkinlik istatistikleri.
- Tehdit avı: parametreli sorgu, zaman çizelgesi, kayıtlı aramalar, CSV, avdan vaka.
- Vaka çalışma alanı: öncelik, etiket, görev listesi, iç yorum, bağlantı, birleştirme, yükseltme, SLA, MTTD/MTTA/MTTR.
- Savunma playbook'ları (kuru çalıştırma varsayılan, onay adımı, iptal, yeniden deneme, idempotent).
- Log kaynakları, kaynağa özel anahtar ve döndürme, webhook / CSV / syslog alımı, kaynak sağlığı.
- Bildirim tercihleri; webhook/e-posta kanalları (varsayılan kapalı, SSRF korumalı), teslimat geçmişi.
- Denetim arama/dışa aktarma, önce/sonra kayıtları ve kimlik bilgisi maskeleme; denetim saklama komutu.
- Arayüz: kenar çubuğu, açık tema, genel arama, kurum seçici, yeni ekranlar, başarısız parti için "İşi yeniden dene" düğmesi, kontrol eşlemesi.
- `scripts/backup.sh` (geçici veritabanında geri yükleme doğrulaması), `scripts/benchmark.py`, `app.demo`, `app.maintenance`, `compose.ca.yaml`.

### Düzeltilenler
- Yeniden denenen parti aynı olayları ikinci kez yazmaya çalışıp sürekli başarısız oluyordu; artık işlenmiş satırlar atlanır.
- nginx, api konteyneri yeniden oluşturulunca 502 veriyordu; API adresi artık istek anında çözülür.
- Webhook alımı nginx'te 16 KiB sınırına takılıyordu; 1 MiB yapıldı.

### Güvenlik
- Kurum değişiminde oturum anahtarı yenilenir.
- Docker derlemesinde TLS doğrulaması kapatılmadan kurumsal CA desteği (BuildKit gizli verisi).

### Geçiş
- Alembic 009: yalnız ekleme; mevcut veriler "Varsayılan kurum"a atanır.

## 8.0.0
Önceki sürüm notları için `DEVELOPMENT_PROGRESS.md` ve `PROGRESS.md` dosyalarına bakın.

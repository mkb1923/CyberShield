# Güvenlik regresyon incelemesi (V10, OWASP Top 10 2021 eşlemesi)

Bu bir iç inceleme ve test eşlemesidir; bağımsız sızma testi veya denetim değildir.

| Kategori | Denetim | Otomatik test (backend/tests) |
|---|---|---|
| A01 Erişim kontrolü | Merkezi rol politikası (eşleşmeyen = Admin), PostgreSQL FORCE RLS, kurum değişiminde üyelik denetimi, görevler ayrılığı (isteğe bağlı), kanıt indirme Analyst+ | `test_admin_only_endpoints`, `test_viewer_read_endpoints`, `test_every_org_scoped_table_has_forced_rls`, `test_direct_object_references_are_isolated`, `test_identity_endpoints_do_not_cross_organizations`, `test_viewer_cannot_download_or_upload_evidence`, `test_separation_of_duties_and_inbox`, `test_queue_view_is_admin_only`, `test_rollup_admin_only` |
| A02 Kriptografik hatalar | Argon2id parolalar, Fernet ile şifreli TOTP anahtarı, SHA-256 kurtarma kodu/oturum/anahtar özetleri, HMAC imzalı alım, sabit zamanlı karşılaştırma | `test_enrollment_requires_password_and_valid_code`, `test_login_needs_second_factor_and_codes_are_single_use`, `test_signed_ingestion_rejects_tampering_and_replay`, `test_responses_carry_no_secrets` |
| A03 Enjeksiyon | Parametreli sorgular, avda ham SQL yok, bildirimsel kurallar, CSV formül nötrleme, dosya adı beyaz listesi | `test_hunt_search_filters_export_and_validation`, `test_compliance_workspace_records_tasks_and_export`, `test_evidence_files_hash_manifest_access_and_integrity` |
| A04 Güvensiz tasarım | Otomatik yanıt varsayılan dry-run, onaylar ve süresi, korelasyon varsayılan kapalı, analist geri bildirimi "gerçek doğru" sayılmaz | `test_dry_run_is_default`, `test_approval_expiry_fails_run_and_retry_waits_again`, `test_quality_reports_analyst_feedback_with_sample_warning` |
| A05 Yanlış yapılandırma | nginx güvenlik başlıkları, `no-store`, hata ayrıntısı sızdırmama, yapılandırma doğrulaması (zayıf metrik belirteci yok sayılır) | `test_security_headers_on_api_responses`, `test_health_and_request_ids`, `test_scrape_token` |
| A06 Bileşenler | Sabit sürümlü bağımlılıklar, CI'da pip-audit ve npm audit | CI (`.github/workflows`) |
| A07 Kimlik doğrulama | MFA, challenge sınırı, giriş hız sınırı, hesap varlığını sızdırmayan hatalar, oturum süresi politikası, yeniden doğrulama, oturum kapatma | `test_challenge_is_bounded`, `test_login_errors_do_not_reveal_accounts`, `test_sensitive_actions_need_recent_authentication`, `test_session_inventory_and_revocation`, `test_session_policy_controls_cookie_lifetime`, `test_switch_rotates_session_token` |
| A08 Veri bütünlüğü | Denetim hash zinciri + günlük doğrulama, kanıt SHA-256 + değişmez sütunlar, idempotent alım, kira kaybında geri alma | `test_audit_hash_chain_detects_tampering`, `test_scheduled_audit_verification_and_evidence_immutability`, `test_idempotent_ingest`, `test_worker_crash_mid_batch_is_recovered_without_duplicates` |
| A09 Günlük ve izleme | Maskelenmiş önce/sonra denetimi, istek kimliği, Prometheus metrikleri (kiracı etiketi yok), kanıt erişim geçmişi | `test_audit_changes_are_redacted`, `test_labels_carry_no_tenant_or_personal_data`, `test_metrics_cover_queue_workers_detectors_and_rollups` |
| A10 SSRF | Webhook yalnız HTTPS/443, genel IP, yeniden çözümleme; dış bildirimler varsayılan kapalı; bağlayıcılar dış sisteme bağlanmaz | `test_notification_prefs_and_ssrf_guard` |
| CSRF | `Origin` birebir eşleşme + `X-CSRF: 1` | `test_csrf_and_origin_are_required_for_writes` |
| XSS (kanıt) | Kanıt her zaman `application/octet-stream` ek, `nosniff`, `CSP sandbox`; arayüz React ile kaçışlı çıktı | `test_evidence_files_hash_manifest_access_and_integrity` |
| DoS | IP başına istek sınırı, gövde/satır sınırları, kurum başına kuyruk sınırı, 5 MiB kanıt sınırı | `test_limit`, `test_backpressure_rejects_when_backlog_is_full`, `test_evidence_files_hash_manifest_access_and_integrity` |

## API yanıtlarında hassas veri incelemesi
`test_responses_carry_no_secrets` 20'den fazla okuma uç noktasını tarar: parola/özet/MFA anahtarı/kurtarma kodu özeti/kanıt içeriği anahtarları ve oturum çerezi ile TOTP anahtarının değeri hiçbir yanıtta yoktur. TOTP anahtarı yalnız kurulum yanıtında bir kez, kurtarma kodları yalnız oluşturulduklarında bir kez döner.

## Bilinen açık noktalar
- MFA isteğe bağlıdır; kurum yöneticisi zorunlu kılmalıdır.
- Görevler ayrılığı varsayılan kapalıdır (geriye uyum).
- Kanıt dosyaları kötü amaçlı içerik için taranmaz; yalnız saklanır ve indirilir.
- Denetim zinciri ve kanıt bütünlüğü, veritabanı sahibi rolüne karşı dış değişmez depolama olmadan tam koruma sağlamaz.

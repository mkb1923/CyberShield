# Kimlik, MFA ve oturumlar (V10)

## TOTP çok faktörlü kimlik doğrulama
- Standart TOTP (RFC 6238, 30 sn, 6 hane; `pyotp`). Saat kayması için ±1 adım kabul edilir.
- Her adım bir kez kullanılabilir: başarılı doğrulama `users.mfa_last_step` alanını koşullu güncelleyerek ilerletir, aynı kod ikinci kez reddedilir.
- TOTP anahtarı veritabanında **Fernet** (`cryptography`) ile şifreli saklanır. Anahtar `CS_DATA_KEY` ya da `CS_DATA_KEY_FILE` (Compose: `keys` servisi `/keys/data_key` üretir, 0400). Anahtar yoksa MFA kurulumu 503 döner; şifreli anahtar olmadan MFA'lı kullanıcılar giriş yapamaz.
- Kurtarma kodları: 10 adet, 80 bit rastgele; yalnız SHA-256 özetleri saklanır, kullanılınca işaretlenir. Kodlar yalnız bir kez gösterilir.
- Kurulum, kapatma ve kod yenileme parola ve (etkinse) geçerli bir ikinci faktör ister.

## Giriş akışı
1. `POST /api/login` parola doğruysa ve MFA etkinse oturum açmaz; `{mfa_required, challenge}` döner. Challenge Redis'te 300 sn yaşar, en fazla 5 deneme.
2. `POST /api/login/mfa {challenge, code}` TOTP veya kurtarma koduyla oturumu açar.
- Hatalı kullanıcı, hatalı parola ve MFA durumu için yanıtlar aynıdır; hesabın varlığı veya MFA kullanıp kullanmadığı açığa çıkmaz.
- Redis erişilemezse MFA'lı giriş kapalı kalır (fail closed).

## Yakın zamanda doğrulama (re-auth)
Kullanıcı yönetimi, kurum güvenlik politikası, anahtar/kaynak döndürme, bildirim kanalları, ayarlar, yönetişim, kanıt silme gibi hassas işlemler son 10 dakikada parola (+ ikinci faktör) girilmesini ister. API `403` + `X-CS-Reauth: 1` döner; arayüz pencere açar ve isteği bir kez yeniden dener. Tam liste: `docs/PERMISSIONS.md`.

## Kurum politikası
`PUT /api/orgs/security`:
- `mfa_required`: açıkken MFA'sız üyeler yalnız MFA kurulum uç noktalarına erişir (`403` + `X-CS-MFA-Setup: 1`). Açmak için yöneticinin kendisinin MFA'sı olmalıdır.
- `session_idle` (sn) ve `session_lifetime` (sn): yeni oturumlara uygulanır.

## Oturumlar
- Her oturumun kimliği (`sid`), oluşturulma, son görülme, bitiş, IP ve tarayıcı bilgisi tutulur. Çerez değeri yalnız SHA-256 özeti olarak saklanır.
- Kullanıcı kendi oturumlarını görür ve kapatır (`/api/sessions`, `revoke-others`).
- Yönetici bir üyenin oturumlarını görür/kapatır (`/api/users/{id}/sessions`), kurumun tüm oturumlarını kapatabilir (`/api/orgs/sessions/revoke`). Platform yöneticisi tüm oturumları kapatabilir.
- Son 30 günde başarılı giriş yapılmamış bir IP'den giriş olduğunda kullanıcıya uygulama içi bildirim gider (e-posta gönderilmez).

## Hesap kurtarma
- Kullanıcı: kurtarma kodlarından biri.
- Yönetici: `DELETE /api/users/{id}/mfa` (kendi hesabı ve platform yöneticileri hariç; yeniden doğrulama gerekir), denetim kaydına düşer.
- Son çare, sunucuda: `docker compose run --rm migrate python -m app.maintenance mfa-reset KULLANICI` ve `revoke-sessions [KULLANICI]`.

## Yapılmayanlar
- OIDC/SSO ve WebAuthn uygulanmadı (öncelik sırasında P1 maddeleri tamamlandı, OIDC isteğe bağlıydı).
- Özel roller yok; Viewer/Analyst/Admin sabittir.
- Şüpheli giriş bildirimi yalnız "yeni IP" kuralıdır; konum veya cihaz parmak izi kullanılmaz.

## Anahtar yönetimi sınırı
`data_key` kaybolursa şifreli TOTP anahtarları çözülemez: etkilenen kullanıcıların MFA'sı `mfa-reset` ile sıfırlanmalıdır. `data_key` yedeği veritabanı yedeğinden **ayrı** saklanmalıdır (ikisi birlikte ele geçirilirse şifreleme koruma sağlamaz). Anahtar döndürme aracı yoktur.

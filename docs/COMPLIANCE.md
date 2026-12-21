# Kontrol eşlemesi (öz değerlendirme)

> Bu belge, CyberShield yeteneklerinin ISO/IEC 27001:2022 Ek A, NIST CSF 2.0 ve CIS Controls v8 kontrolleriyle nasıl ilişkilendiğini gösteren bir **öz değerlendirmedir**. Sertifika, denetim görüşü veya uyum beyanı değildir. Bir kurumun uyumu; süreçlerine, kapsamına ve bağımsız denetime bağlıdır.

Aynı tablo uygulamada **Reports → Kontrol eşlemesi** bölümünde, kurumun canlı kanıt sayılarıyla (`GET /api/compliance`) gösterilir. Kaynak: `backend/app/compliance.py`.

| Alan | ISO 27001 | NIST CSF 2.0 | CIS v8 | Durum | Not |
|---|---|---|---|---|---|
| Olay kaydı ve izleme | A.8.15, A.8.16 | DE.CM-01, DE.CM-09 | 8.2, 8.11 | Karşılanıyor | Çok kaynaklı alım, normalizasyon, kaynak sağlığı |
| Yönetici işlemleri denetimi | A.8.15, A.5.28 | PR.PS-04 | 8.5 | Uygulandı | Ekleme-yalnız; kurum başına SHA-256 hash zinciri ve doğrulama; dış WORM yok |
| Rol tabanlı erişim, kurum yalıtımı | A.5.15, A.8.2, A.8.3 | PR.AA-05 | 6.8 | Kısmi | RLS var; MFA/SSO yok |
| Tespit ve anomali | A.8.16 | DE.AE-02, DE.AE-03 | 13.1 | Karşılanıyor | İmza, istatistik, korelasyon |
| Olay müdahalesi | A.5.24–A.5.26 | RS.MA-01, RS.AN-03 | 17.4 | Karşılanıyor | Çalışma alanı, SLA, playbook |
| Kanıt toplama | A.5.28 | RS.AN-06 | 17.8 | Kısmi | Kanıt imzası yok |
| Yedekleme ve geri yükleme | A.8.13 | PR.DS-11 | 11.2, 11.5 | Kısmi | Doğrulamalı betik; zamanlama operatörde |
| Saklama | A.5.33 | PR.DS-01 | 3.4 | Karşılanıyor | Kurum bazında log ve denetim saklama |
| Zafiyet yönetimi | A.8.8 | ID.RA-01 | 7.1 | Eksik | Yalnız bağımlılık denetimi (CI) |

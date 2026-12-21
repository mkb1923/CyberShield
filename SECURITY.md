# Güvenlik politikası

## Açık bildirme
Bir güvenlik açığı bulduysanız herkese açık issue açmayın. Depo sahibine GitHub'ın "Report a vulnerability" (özel güvenlik bildirimi) özelliğiyle ulaşın. Bildiriminize etkilenen sürümü, yeniden üretme adımlarını ve etkiyi ekleyin. Yalnız kendi kurulumunuzda ve sentetik verilerle test edin.

## Desteklenen sürümler
Yalnız en son sürüm (10.x) düzeltme alır.

## Kapsam ve tasarım ilkeleri
- Kurum yalıtımı PostgreSQL RLS ile zorlanır; RLS dışı tablolar uç noktada süzülür.
- Uygulama rolü en az yetkiyle çalışır; denetim kaydı uygulama için ekleme-yalnızdır.
- Dış bildirimler varsayılan kapalıdır ve SSRF denetiminden geçer.
- Otomatik yanıt dış altyapıyı değiştirmez; yıkıcı eylemler yönetici onayı ister.
- Kimlik: TOTP MFA, kurtarma kodları, oturum yönetimi, hassas işlemlerde yeniden doğrulama ([docs/IDENTITY.md](docs/IDENTITY.md)).
- Kanıt dosyaları çalıştırılmaz veya ayrıştırılmaz; her zaman indirme olarak sunulur.
- Yetki matrisi: [docs/PERMISSIONS.md](docs/PERMISSIONS.md).
- Ayrıntılı tehdit modeli: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

CyberShield bağımsız bir güvenlik denetiminden geçmemiştir ve herhangi bir standarda göre sertifikalı değildir.

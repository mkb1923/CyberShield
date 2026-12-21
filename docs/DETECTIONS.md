# Tespit kuralları, güven ve risk

Bu belge, CyberShield 8.0 tespit motorunun (`backend/app/detection.py`, `backend/app/engine.py`, `backend/app/catalog.py`, `backend/app/risk.py`) nasıl çalıştığını anlatır. Tablolardaki eşikler varsayılan değerlerdir. Hepsi **Threats → Tespit kuralları** ekranından değiştirilebilir. Her değişiklik yeni bir kural sürümü olarak saklanır.

## Genel akış

1. Worker, bekleyen alım partisini kilitler, satırları ayrıştırır ve ortak olay şemasına (UTC) yazar.
2. Kimlik doğrulama kuralları (`detect`) ve genişletilmiş dedektörler (`engine.run`) yalnızca o partideki olayların zaman pencerelerini değerlendirir. Geç gelen olaylar kendi olay zamanlarına göre değerlendirilir.
3. Bir eşleşme `raise_alert` fonksiyonuna gider:
   - Aynı kural, boyut (IP, hesap vb.) ve anahtar için **açık bir alarm varsa** yeni alarm açılmaz. Yeni kanıt mevcut alarma eklenir, `duplicates` sayacı artar ve puan güncellenir.
   - Kurala daha önce bağlanmış olaylar ikinci kez sayılmaz.
   - Kanıt listesi alarm başına 500 olayla sınırlıdır.
4. Yeni alarm için risk hesaplanır, alarm korelasyonla bir vakaya bağlanır ve yanıt politikaları değerlendirilir.
5. İzin listesindeki (CIDR) kaynaklar tüm dedektörlerde atlanır.

## Kurallar

Puan = kural ağırlığı + eşik aşımı (en fazla +10) + ek puan. En fazla 100 olabilir. Önem derecesi puana göre belirlenir: 0–24 Düşük, 25–49 Orta, 50–74 Yüksek, 75–100 Kritik.

| Kural | Koşul (varsayılan) | Ağırlık | MITRE |
|---|---|---|---|
| `brute_force` Kaba kuvvet | Aynı IP veya hesapta 300 sn içinde ≥10 başarısız giriş | 50 | T1110.001 |
| `password_spraying` Parola püskürtme | Aynı IP'den 300 sn içinde ≥5 farklı hesaba başarısız giriş | 60 | T1110.003 |
| `success_after_failures` | Kaba kuvvet eşiğini aşan kaynaktan başarılı giriş | 75–80 | T1110, T1078 |
| `credential_stuffing` Kimlik bilgisi doldurma | Pencere içinde ≥20 hesap, ≥3 IP, hesap başına ≤3 deneme | 65 | T1110.004 |
| `new_source_login` Yeni kaynaktan giriş | En az 3 önceki başarılı girişi olan hesapta, daha önce görülmemiş /24 (IPv4) veya /64 (IPv6) ağdan başarılı giriş | 35 | T1078 |
| `sql_injection` | İstek satırında SQLi imzası, sinyal ≥30 | 55 (+10 yanıt 2xx ise) | T1190 |
| `xss` | XSS imzası, sinyal ≥30 | 55 | T1189, T1059.007 |
| `path_traversal` | `../`, kodlanmış geçiş veya sistem dosyası hedefi | 55 (+10 yanıt 2xx ise) | T1190, T1083 |
| `request_flood` Anormal istek sıklığı | IP başına 60 sn içinde ≥300 istek | 40 | T1499 |
| `unauthorized_access` | IP başına 300 sn içinde ≥20 adet 401/403 | 45 | T1078 |
| `sensitive_path_probe` Hassas yol taraması | IP başına 300 sn içinde ≥5 farklı hassas yola 4xx/5xx yanıtlı istek | 45 | T1595.003 |
| `ioc_match` | Olay, etkin ve **doğrulanmış** bir göstergeyle eşleşir | 70 (+10 gösterge önemi Kritik ise) | Göstergeye bağlı |
| `behavioral_anomaly` | Isolation Forest aykırı IP-saat kovası, hacim ≥20 | 30 | — |
| `manual_report` | Analistin elle açtığı vaka | — | — |

Web imzaları URL çözülmüş (`%2e%2e`, çift kodlama dahil) istek yolu ve sorgu üzerinde çalışır. Her imzanın bir sinyal değeri vardır. Eşleşen imzaların sinyali toplanır ve alarm açıklamasında hangi imzaların eşleştiği yazılır.

Kimlik bilgisi doldurma tespit edildiğinde, aynı IP'lerin açtığı parola püskürtme alarmları aynı vakaya bağlanır. Böylece tek bir saldırı tek bir vaka olarak görünür.

## Güven

`confidence = başlangıç + adım × log2(gözlenen / eşik)`. Sonuç kural tavanıyla sınırlanır.

| Kural | Başlangıç | Adım | Tavan |
|---|---|---|---|
| brute_force | 65 | 8 | 95 |
| password_spraying | 70 | 8 | 95 |
| success_after_failures | 80 | 5 | 97 |
| credential_stuffing | 70 | 6 | 95 |
| new_source_login | 45 | 5 | 70 |
| request_flood, unauthorized_access | 60 | 8 | 92 |
| sensitive_path_probe | 65 | 8 | 92 |
| web imzaları | sinyal değeri | — | 95 |
| ioc_match | gösterge güveni | — | 98 |
| behavioral_anomaly | 50 | 5 | 75 |

## Risk puanı (model v3)

```
risk = tespit puanı
     + güven düzeltmesi     (güven − 75) / 5           −15 … +5
     + varlık önemi         düşük 0 · orta +5 · yüksek +10 · kritik +15
     + geçmiş               aynı varlıklarda son 30 gündeki her alarm +3, en fazla +10
     + korelasyon           aynı vakadaki her farklı kural +5, en fazla +10
     + izleme listesi       sezgisel gösterge eşleşmesi +5
     − güncellik (okuma anında)  ≤24 sa 0 · ≤7 gün −5 · ≤30 gün −10 · daha eski −20
```

Sonuç 0–100 aralığında tutulur. Kategoriler önem dereceleriyle aynıdır. Her bileşen, değeriyle birlikte bir açıklama cümlesi olarak saklanır. Arayüz ve PDF raporu bu cümleleri gösterir.

Vaka listesindeki risk, vakadaki alarmların kayıtlı en yüksek puanıdır. Bu puana güncellik düşüşü uygulanmaz. Vaka ayrıntısında ise en yüksek riskli alarmın güncel (düşüş uygulanmış) dökümü gösterilir.

## Korelasyon

Yeni bir alarm; aynı kaynak IP, hesap veya sunucu varlığını paylaşan ve son `correlation_seconds` (varsayılan 3600 sn) içinde etkinlik gösteren **açık** vakalara bağlanır. Birden fazla vaka eşleşirse en eski vaka ana vaka olur, diğerleri ona bağlanır ve vaka geçmişine bir "korelasyon" kaydı düşer. Bağlı (alt) vakalar ana vakanın durumunu ve sorumlusunu izler.

## Yanıt politikaları (varsayılan)

| Politika | Eylem | En az önem | En az güven | Onay |
|---|---|---|---|---|
| Kritik alarm bildirimi | Yöneticileri bilgilendir | Kritik | 0 | Hayır |
| Şüpheli IP işaretleme | IP'yi izleme listesine al (7 gün, sezgisel) | Yüksek | 70 | Hayır |
| Geçici IP kısıtlaması önerisi | Engelleme listesine ekle (24 saat) | Kritik | 80 | **Evet** |
| Hesap koruma önerisi | Hesap koruma adımları (öneri) | Kritik | 80 | **Evet** |
| İnceleme raporu | Rapor oluştur | Yüksek | 0 | Hayır |

Dry-run açıkken (varsayılan) hiçbir eylem uygulanmaz, yalnızca "simüle" kaydı oluşur. Bir IP kısıtlaması şu durumlardan birinde onaylansa bile **engellenir**:

- IP korunan ağlarda (varsayılan `127.0.0.0/8`, `::1/128`) bulunuyorsa.
- IP tespit izin listesindeyse.
- IP son 7 günde CyberShield'e başarıyla giriş yapmışsa.

## Bilinen tespit sınırlamaları

- İmza tabanlı web tespiti, gizlenmiş yükleri kaçırabilir. Gövde (POST body) içeriği incelenmez, çünkü erişim logları bu içeriği taşımaz.
- Yeni kaynak tespiti ağ düzeyindedir (/24, /64). Mobil ve CGNAT kullanıcılarında yanlış pozitif üretebilir. Bu nedenle güven tavanı 70'tir.
- Anomali modeli en az 48 geçmiş IP-saat örneği olmadan çalışmaz.
- Eşikler örnek değerlerdir. Kendi trafiğinize göre ayarlanmalıdır.

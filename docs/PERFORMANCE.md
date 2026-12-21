# Performans ölçümleri (gerçek, tek makine)

`scripts/benchmark.py` ile 2026-12-20T13:25:55+00:00 tarihinde ölçüldü. Ham çıktı: [performance-2026-12-20.json](performance-2026-12-20.json). Değerler tahmin veya dış değer değildir; her boyut için yeni, geçici bir PostgreSQL veritabanı oluşturulup ölçümden sonra silindi.

**Ortam:** 4 vCPU, 15.7 GiB RAM, PostgreSQL 16.15, Python 3.12.3, Linux bulut kapsayıcısı. API süreç içi TestClient ile çağrıldı (ağ ve nginx atlaması yok); worker tek süreç. Olaylar sentetik Linux auth satırlarıdır (son 24 saate yayılmış, %30 başarısız).

## Alım ve işleme

| İstenen olay | Saklanan olay | Alarm | Alım API (sn) | İşleme (sn) | İşleme (olay/sn) |
|---|---|---|---|---|---|
| 1,000 | 1,000 | 3 | 0.03 | 0.91 | 1099.0 |
| 10,000 | 10,000 | 246 | 0.21 | 11.61 | 861.2 |
| 100,000 | 100,000 | 309 | 2.29 | 161.15 | 620.5 |

İşleme süresi; ayrıştırma, tespit kuralları, davranış analitiği, özel kurallar ve korelasyonu kapsar. Parti başına süre veri büyüdükçe artar (5000 satırlık parti: ~6 sn → ~10 sn), çünkü pencere sorguları daha çok geçmiş tarar.

## API gecikmesi (p50 / p95 ms, 15 istek)

| Uç nokta | 1k | 10k | 100k |
|---|---|---|---|
| `GET /api/soc/overview?range=24h` | 31.5 / 49.0 | 66.2 / 76.9 | 433.0 / 447.9 |
| `GET /api/alerts` | 10.2 / 12.7 | 20.0 / 21.9 | 19.6 / 22.1 |
| `GET /api/incidents` | 10.3 / 12.7 | 11.9 / 14.3 | 13.8 / 17.8 |
| `GET /api/logs` | 14.0 / 68.4 | 12.4 / 21.9 | 13.2 / 17.1 |
| `GET /api/assets` | 8.1 / 10.6 | 8.5 / 9.7 | 8.7 / 9.8 |
| `POST /api/hunt/search (2 conditions, 48h)` | 15.1 / 18.3 | 21.9 / 25.9 | 66.9 / 75.7 |

## İkinci ölçüm (SOC paneli optimizasyonundan sonra, 15:13 UTC)

Ham çıktı: [performance-2026-12-20b.json](performance-2026-12-20b.json). Aynı makinede, ancak kod değişmemiş uç noktalar da (`/api/assets` 8.7 → 18.2 ms p50) yaklaşık 2 kat yavaş ölçüldü; yani ortam bu sırada daha yavaştı. Bu yüzden iki tablo doğrudan karşılaştırılmamalıdır.

| Ölçüm (100k olay) | Değer |
|---|---|
| İşleme | 227.7 sn (439 olay/sn) |
| `GET /api/soc/overview` p50 / p95 | 332.9 / 484.0 ms |
| `POST /api/hunt/search` p50 / p95 | 114.6 / 127.3 ms |
| `GET /api/alerts` p50 / p95 | 36.2 / 186.8 ms |

### Aynı ortamda A/B karşılaştırması (yalnız SOC paneli)

Eski (`15e50e1~1`) ve yeni `soc.py`, 100k olaylı yeni bir geçici veritabanında art arda, her biri 15 istekle ölçüldü (iki tur):

| Sürüm | p50 (ms) | p95 (ms) |
|---|---|---|
| Eski, tur 1 / tur 2 | 336.0 / 380.0 | 497.2 / 475.2 |
| Yeni, tur 1 / tur 2 | 240.8 / 200.1 | 269.9 / 246.3 |

Yeni sorgu başlık sayılarını tek taramada alır ve parti tablosuna yalnız tekrar denenmiş satırlar için join yapar; p95 yaklaşık %45 düştü.

## Yorum ve doğrulanmış darboğaz

- En yavaş uç nokta hâlâ SOC paneli (`/api/soc/overview`). Optimizasyon sonrası 100k olayda p95 ~250–480 ms (ortama göre). Sorgu seçili aralıktaki olaylar üzerinde toplama yapar. Daha büyük veri için önerilen sonraki adım saatlik önceden toplanmış tablolardır; bu yapılmadı. Ölçülmemiş bir indeks eklenmedi.
- Diğer uç noktalar sayfalı olduğundan veri büyüklüğünden büyük ölçüde bağımsızdır.
- Eşzamanlı kullanıcı yükü, çok worker ve nginx üzerinden ağ gecikmesi ölçülmedi.

Yeniden üretmek için: `CS_PG_URL=postgresql+psycopg://postgres:...@127.0.0.1/postgres python scripts/benchmark.py 1000 10000 100000`

## Sürüm 10 ölçümleri (16:43–16:58 UTC, aynı makine)

Ham sonuç: [performance-v10-2026-12-20.json](performance-v10-2026-12-20.json). Ortam: 4 CPU, 15,7 GiB, PostgreSQL 16.15, Python 3.12.3. Her boyut için yeni geçici veritabanı, gerçek alım API'si ve gerçek worker; API süreç içi istemciyle (ağ ve nginx yok). Hiçbir değer tahmin veya dışdeğerleme değildir; üretim kapasitesi olarak okunmamalıdır.

### İşleme (tek worker süreci, tek kurum)

| Olay | Alım API | İşleme | Olay/sn | Alarm | Rollup = ham (7 gün) |
|---|---|---|---|---|---|
| 1 000 | 0,04 sn | 1,7 sn | 588 | 3 | evet |
| 10 000 | 0,22 sn | 13,7 sn | 729 | 249 | evet |
| 100 000 | 2,51 sn | 185,3 sn | 540 | 303 | evet |

### API gecikmesi (p50 / p95 ms, 15 istek)

| Uç nokta | 1k | 10k | 100k |
|---|---|---|---|
| SOC paneli 24 sa | 35,8 / 50,1 | 54,8 / 61,4 | 94,8 / 106,9 |
| SOC paneli 7 gün | 34,7 / 40,7 | 48,2 / 52,0 | 68,4 / 83,6 |
| `/api/metrics` | 18,3 / 23,8 | 17,8 / 91,2 | 59,5 / 76,2 |
| Alarmlar | 12,5 / 15,3 | 20,4 / 22,4 | 28,9 / 151,9 |
| Vakalar | 12,7 / 16,5 | 12,6 / 14,8 | 14,6 / 15,7 |
| Loglar | 15,8 / 18,4 | 11,4 / 15,7 | 15,0 / 19,9 |
| Tehdit avı (2 koşul, 48 sa) | 17,7 / 21,7 | 21,9 / 23,5 | 74,2 / 82,4 |

### Eşzamanlı API (8 istemci × 10 istek, SOC paneli 24 sa)

| Olay | p50 | p95 | İstek/sn | Hata |
|---|---|---|---|---|
| 1 000 | 280,6 ms | 359,8 ms | 27,5 | 0 |
| 10 000 | 301,9 ms | 359,3 ms | 26,2 | 0 |
| 100 000 | 330,7 ms | 401,6 ms | 23,6 | 0 |

İstemciler ve API aynı Python sürecinde çalıştığı için (GIL) bu değerler tek API sürecinin eşzamanlı istek altında davranışını gösterir; çok süreçli/çok kopyalı bir dağıtımın kapasitesini göstermez.

### Kuyruk kurtarma (5 toplu iş, sahibi "çökmüş" ve kirası dolmuş)
Her boyutta 5/5 kurtarıldı, işlenmemiş kalan 0. Süre (kurtarma + yeniden işleme): 1k: 1,61 sn; 10k: 2,66 sn; 100k: 12,68 sn (büyük veritabanında tespit daha uzun sürer).

### Bellek (en yüksek RSS)
Benchmark süreci (API + istemciler) 166–184 MiB; en büyük worker süreci 91 / 109 / 126 MiB (1k / 10k / 100k).

### 4 worker süreci, 4 kurum, 100k olay
İşleme 206,5 sn (484 olay/sn), alarm 2 985, tüm toplu işler tamamlandı, rollup = ham. Bu çalışma tek worker çalışmasından **hızlı değildir**: aynı 4 CPU'yu PostgreSQL ile paylaşan 4 süreç, ve veri 4 kuruma bölündüğünde her kurumun kendi taban çizgisiyle ~10 kat daha çok alarm üretilmesi (daha fazla tespit işi). Kurum başına seri tespit nedeniyle tek kurumda worker eklemek de tespiti hızlandırmaz. Bu makinede çok worker'ın getirdiği doğrulanmış kazanç dayanıklılıktır (çökme kurtarma, eşzamanlı işlemde aynı sonuç), verim değil.

### V9.1 ile karşılaştırma (100k olay)

| | V9.1.0 (13:25) | V9.1.0 (15:13) | V10 (16:43) |
|---|---|---|---|
| İşleme olay/sn | 620,5 | 439,2 | 539,6 |
| SOC paneli 24 sa p95 | 447,9 ms | 484,0 ms | 106,9 ms |
| Alarmlar p95 | 22,1 ms | 186,8 ms | 151,9 ms |
| Tehdit avı p95 | 75,7 ms | 127,3 ms | 82,4 ms |

Ölçümler farklı saatlerde alındı ve bu ortamın hızı ölçümler arasında belirgin değişiyor (aynı V9.1 kodu 620 ve 439 olay/sn verdi). Bu nedenle işleme hızındaki fark ortam gürültüsünden ayırt edilemez. Aynı oturumdaki A/B karşılaştırması (yalnız SOC paneli, 100k olay, iki tur): V9.1 p95 321,6 / 331,0 ms, V10 166,9 / 179,8 ms; V10 rollup okumasının paneli hızlandırdığı bu A/B ile doğrulandı.

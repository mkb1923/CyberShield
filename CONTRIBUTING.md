# Katkı rehberi

1. Bir dal açın; ana dala doğrudan itmeyin.
2. Backend: `cd backend && pip install -r dev.txt && ruff format . && ruff check . && python -m pytest -q`.
   Kurum yalıtımına dokunan her değişiklikte PostgreSQL testlerini de çalıştırın:
   `CS_PG_URL=postgresql+psycopg://postgres:<parola>@127.0.0.1/postgres python -m pytest -q tests/test_tenancy_pg.py`.
3. Frontend: `cd frontend && npm ci && npm run build`.
4. Yeni tablo eklerken `schema_v9.TENANT` listesine ekleyin (RLS), geçişi Alembic ile yazın ve uygulama rolüne yalnız gereken yetkileri verin.
5. Testleri zayıflatmayın veya atlamayın; her hata düzeltmesine regresyon testi ekleyin.
6. Testlerde yalnız sentetik veri ve RFC 5737 belge IP'leri kullanın; dış sistemlere bağlanmayın.
7. Gizli bilgi (parola, anahtar, `.env`, döküm dosyaları) commit etmeyin.

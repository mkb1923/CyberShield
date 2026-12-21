# Contributing

1. Work on a branch; do not push to `main` directly. Open a pull request.
2. Backend:

   ```sh
   cd backend
   pip install -r dev.txt
   ruff format . && ruff check .
   python -m pytest -q
   ```

   Changes that touch tenancy, queries or migrations must also pass the
   PostgreSQL tests (they create and drop temporary databases):

   ```sh
   CS_PG_URL=postgresql+psycopg://postgres:<password>@127.0.0.1/postgres python -m pytest -q
   ```

3. Frontend: `cd frontend && npm ci && npm run build` (locale check, TypeScript
   and Vite build). New interface text goes through `ui()` and must exist in
   all ten locale files with the same placeholders.
4. New tables: add them to `schema_v9.TENANT` (RLS), write an Alembic
   migration and grant the application role only what it needs.
5. Detection changes: tune on the `development` split only
   (`docs/EVALUATION.md`), check `validation`, and never use the `final`
   split to choose thresholds.
6. Do not weaken or skip tests; add a regression test with every fix.
7. Tests use synthetic data and RFC 5737 / RFC 3849 documentation addresses
   only, and never connect to external systems.
8. Never commit secrets, `.env` files, database dumps, backups or key archives.

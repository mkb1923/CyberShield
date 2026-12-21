# V13 foundation

- Baseline 27b341b from supplied ZIP, no upstream Git metadata. Work on v13/foundation.
- Inspected 001–016, Compose, application and CI. No database supplied. PostgreSQL 16.16 isolated on loopback 55439.
- Initial invalid environment run (unavailable socket, Redis client dependency conflict) had 157 failures, 27 errors, 36 passes. Restored pinned Redis client and switched to authenticated TCP. Rerun pending.
- Pending migration drift checks, upgrade fixtures, runtime audit, deployment tests and UI plan. Docker unavailable here.

## Migration checkpoint
- Verified one 001–016 chain. Scalar hash function already present. No evidence explaining who/what marked the damaged database 009. The 009 backfill rewrites tenant assignments and must never be replayed automatically.
- Added transactional advisory lock, bounded lock wait, pre/post checks for migration landmarks, RLS, role privileges, audit trigger/signatures and recovery schema. Unknown pre-011 recovery tables block without mutation, even empty ones.
- Real PG 16.16 tests passed (25, migration + tenancy). Includes 007–010, synthetic repaired 016, repeated head, forced drift, lock conflict and audit tampering. Separate 58-test access/tenancy run passed. Full suite requires keeping PG alive in same command session (193 passed, 27 connection errors with server stopped).

## Identity and API
- Require atomic challenge deletion before issuing an MFA session. Lost claims roll back recovery-code consumption. Identity suite 12 passed.
- Reset organization context in finally. Fail closed with 503 on Redis/DB outages. Added alternate Redis port support for isolated API and workers. Live dependency test pending.

## Deployment checkpoint
- Restored default-org RLS context for bootstrap locking and the Compose check. Added Redis readiness dependency, named AOF storage, worker shutdown handling, alternate web port and isolated restart script without volume deletion.
- 230 passed, 0 failed/errors/skips on PG-enabled regression run. FastAPI TestClient deprecation warning. Health subset 4 passed. Frontend npm ci and build passed.
- Native PG 16.16 fresh SCRAM role + repeated migrations, Redis 7.4.7, API, worker, insights and Chromium 141 passed. Stopped Redis yielded livez 200 / ready 503 / me 503. Recovered Redis and restarted API. Browser login, WebSocket, sidebar, 10-line ingestion and alert/incident link in 2417 ms. Both workers stopped cleanly.
- Compose v2.39.4 config passed. Docker socket unavailable. Browser used a temporary ASGI static-file router instead of nginx. No real production database used.

## Concurrency
- Block backward stamps that would replay V8–V10 backfills. Serialize global rule number allocation across tenants. Restrict ingestion retries to the tenant idempotency index.
- New parallel PostgreSQL test requires distinct rule versions and one accepted batch across four submissions. Full suite rerun in progress.
- Repeated the native browser smoke test through nginx 1.26.3 using local ports, static path and upstream. Passed in 2364 ms from ingest to alert/incident. Docker DNS and container lifecycle still unverified.

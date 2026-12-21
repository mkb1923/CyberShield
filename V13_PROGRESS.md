# CyberShield V13 · Phase 1

**Open gate** — Docker startup and restart require a host with a working daemon. No production connection, volume deletion, push or ZIP generation. Baseline 27b341b reflects the supplied archive, which contained no Git history. Branch v13/foundation.

## Implemented

- Verified linear revisions 001–016. The origin of the false 009 stamp is unknown. Alembic trusted it, 010 depended on missing V9 columns and 011 create_all skipped existing recovery tables regardless of shape. The supplied 010 already used scalar hash arguments.
- Transactional pre/post checks, advisory migration lock, 15s lock wait, SCRAM role creation and refusal of RLS-bypassing roles. Checks include V8/V9 columns, tenant policy presence, audit signatures and trigger, MFA and later migration landmarks. These are targeted checks, not a full schema diff.
- Single-use MFA challenge claim with recovery-code rollback, request context cleanup, 503 for unavailable dependencies, scoped first-admin lock, global rule version serialization and narrow idempotency retries.
- Compose now waits for Redis for workers, persists AOF, allows a separate web port and extends shutdown grace. Insights handles signals. Stopped heartbeats fail health checks. Isolated E2E script preserves volumes.
- Kept existing React application, shared WebSocket, explicitly marked demo organization and operational data separation. See docs/V13_UI_PLAN.md.

## Verification

- Final backend suite with PostgreSQL 16.16 on loopback 55439 ran in 120.67s. 232 passed, 0 failed, 0 errors, 0 skipped. One Starlette TestClient deprecation warning. Existing unit tests also use SQLite and fakeredis.
- Real PG fresh upgrades, 007–010, synthetic repaired 016, repeated head, wrong stamps in both directions, empty/populated legacy collisions, lock contention, disabled RLS/trigger, audit backfill, concurrent inserts, tamper and signed bundle checks. Auth, MFA, cross-tenant, queue, concurrent ingestion, rule changes, alerts, incidents and response approvals covered.
- Native second fresh cluster on 55440 with SCRAM shield login, Redis 7.4.7 on 16389, Uvicorn, both workers and nginx 1.26.3 on 18082. Localized key path, nginx port, root and upstream for this run. Both workers healthy. Redis interruption returned livez 200, ready and me 503. Redis recovery and API restart restored readiness. HTTP login, audit permissions, logout and revocation passed. Chromium 141 login, WebSocket, sidebar and 10-line synthetic ingestion to alert and incident link passed in 2364 ms. Both workers exited cleanly.
- Ruff check and format, pip check, npm ci, TypeScript/Vite build and npm audit --omit=dev passed. Compose 2.39.4 config passed for core and monitoring. Docker daemon socket unavailable. No container, Docker DNS or image-build verification.
- Superseded harness attempts had 157 failures and 27 errors with conflicting Redis client and blocked Unix sockets, then 27 connection errors when the test server exited. Corrected the environment and ran the full suite in one session.

## Deployment and limits

Use a fresh project name and unused port in a clean checkout. Never attach production volumes for a trial.

```sh
export CS_WEB_PORT=18080 ORIGIN=http://localhost:18080 APP_VERSION=13-dev
docker compose -p cs13trial config --quiet
docker compose -p cs13trial up -d --build --wait --wait-timeout 240
docker compose -p cs13trial ps -a
docker compose -p cs13trial exec api python -m app.bootstrap
docker compose -p cs13trial run --rm --no-deps migrate python -m app.maintenance audit-verify
curl -fsS http://localhost:18080/api/ready
```

Bootstrap is for an empty installation only. For the separate restart smoke test install Playwright as in CI and run CS_WEB_PORT=18081 bash tests/e2e/run.sh. It leaves test volumes intact.

For existing deployments, preserve the database and matching keys together. Test a verified backup on an isolated host. If validation stops, compare the reported objects with a clean matching revision. Never stamp around failures or blindly replay 009, which reassigns audit ownership. Review legacy table dependencies, grants and MFA usage. Archive only confirmed empty tables under operator supervision. Populated legacy schemas require a separately verified conversion retaining hashes and consumption state. The original repaired database was unavailable.

Residual risks include application-controlled tenant settings, explicitly filtered global credential/audit tables, and retention allowing prefix removal. Restrict application-role access and retain independent signed audit snapshots. Review any unexpected 503 against recorded state before retrying a write. No production load or exhaustive security assessment performed.

## Phase 2 · enterprise UI
- Started v13/enterprise-ui at cb47edf. User reports Windows Docker startup/restart passed. No new Docker evidence here. The written visual brief arrived without its reference image.
- Replaced live DOM rewriting with explicit string lookups, lazy locale packs, English fallback, browser matching, a persistent native selector, early theme initialization and localized date formatting. Production build and initial 1,340-key parity check passed. Existing Turkish strings and English glossary extended with offline machine translation and manual terminology edits. No native-speaker review. Runtime coverage review pending.
- Applied navy/light tokens, compact responsive navigation, original SVG marks and controls, RTL logical spacing and persistent collapse. Browser testing caught /me policy fields being mistaken for a login challenge. Session restoration now requires a real challenge and handles anonymous 401 by status. Confirmed organization switch in Chromium against a synthetic demo tenant.
- Dashboard now shows the real event series with keyboard scrubbing, current priority incidents by risk, severity, operational links, freshness and authentication trends. Preserved generated title evidence suffixes and manually authored titles. Added clipboard control. Native PostgreSQL/Redis/nginx browser run on 1,271 synthetic events.
- Chromium locale matrix passed all ten languages × both themes × five target viewport sizes on the dashboard. No detected document overflow or console errors. First regression run had 231 passes and one literal-source assertion after localization. Restored the original edit heading expression inside the translator. Rerun pending.
- Fixed 390px filter overflow in incidents, threats and intelligence. Reviewed dark/light dashboard and incident captures, Japanese and Arabic rendering. Reran all 13 modules, filter/sort, session restore, viewer controls, drawer, alert links, theme and logout. Test-only request returned simulated after approval with dry run restored. Second suite 232 passed, no skips. Fresh isolated nginx ingestion smoke passed in 1,888 ms.

### Phase 2 verification and remaining work
- Final TypeScript/Vite build passed. 1,441 English catalog entries checked across ten languages with placeholder parity. Main JS 109.83 kB gzip plus bootstrap, English fallback and the selected non-English pack. No added runtime dependency.
- Final regression run 232 passed, 0 failed, 0 skipped in 139.31s with one TestClient deprecation warning. Native PostgreSQL, Redis, nginx, workers and Chromium used. Docker daemon unavailable here.
- Dashboard 100 combinations passed (10 languages × 2 themes × 5 sizes). Browser locale matching, unsupported locale fallback, German validation, raw Turkish log and IP preservation passed. A repeated operational run reached HTTP 429 during logout. After cooldown the complete navigation and role run passed without changing limits.
- No native-speaker signoff for any language. Some API descriptions, playbook content, risk explanations and dynamic messages remain Turkish. Review these at source with stable message codes, keeping original evidence intact. The dashboard matrix does not cover every page in every locale. Full localization acceptance remains open.

## Phase 3 — Security intelligence
- Checkpoint 0a48b73. Existing engine, analytics, correlation, risk, incident, intel and playbook modules retained. Phase 2 reports 232 passes. Revalidation pending.
- Correlation now filters event links by entity and event time, checks a later known endpoint for late arrivals, retains source evidence, handles later footholds and bounds incident overlap in both directions. Closed-alert cooldown defaults to zero. Five original correlation checks and two new checks passed. PostgreSQL 16 migration/tenant subset 27 passed when server and tests shared a network namespace.
- Daily UTC profiles now use median, MAD and active-day coverage. Optional host profiles, configurable minimum history and a bounded behavior contribution use the existing audited config and risk breakdown. Nine focused checks passed.
- Incident graph adds ordered, deduplicated observations with linked detections. Added domain boundary matching and domain/URL validation, list validation after hunt parsing, PostgreSQL hunt statement timeout, disabled/closed workflow guards and three logged retries. Full regression started.
- Analyst controls and observed incident/alert evidence integrated across ten catalogs. Build passed with 1,449 keys. Standalone Chromium test passed on the production build against the test API including a 390px overflow check. Regression 239 passed. Separate 160-event evaluation: TP 4, FP 1, TN 5, FN 2.
- Added regression checks for retry limits, cooldown and a real PostgreSQL late join split across two organizations. All ten Phase 3 checks passed on an isolated database. Next focus is custom-rule window evaluation.
- Custom-rule windows now maintain distinct counts incrementally and only select peaks containing fresh observations during batch evaluation. Measured one 3,000-event rule over five runs, median 371.651 ms before and 2.445 ms after. Identical first 500 evidence IDs. Final regression underway.
- Final regression 243 passed, 0 failed, 0 skipped in 118.49 s with one TestClient deprecation warning. Separate PostgreSQL 16.2 / Redis 7.4.2 queue run processed 10/10 batches and 1,000 events. Build, lint and standalone browser smoke passed. Docker unavailable. See docs/PHASE3.md for limits, reproducible measurements and Windows isolation instructions.

## Phase 3.5 · Detection expansion
- Checkpoint 5f7bd35. Reviewed Phase 3 notes, 243-test baseline and documented evaluation caps. Existing installations remain separate.
- Added opt-in auth_pressure with configurable spread, sustained and post-failure signals. Locked scenario generator, splits and thresholds after development smoke (1,200 rows). No threshold selection on held-out data.
- Same 240 held-out scenarios, baseline/expanded F1 0.491/0.800. Both precision and recall 0.800 after expansion. Kept opt-in. Removed first-200 and last-three-day slicing. Ordered scans per touched entity found oldest match across 100k events. 1,002 alert groups preserved. Capacity exceptions roll back to worker retry.
- Emergency stop persisted in tenant governance JSON, serialized with settings locks. Stop freezes approval, retry, manual and automatic actions. Recovery keeps dry-run. Added admin and cross-tenant tests.
- Sigma normalized subset preview parses bounded YAML without object construction. Validated a translated rule via existing synthetic engine, rejected malformed and unsupported fixtures. Emergency stop/enterprise subset 66 passed.
- Migration 017 extends the IOC constraint, adds tenant settings and RLS-protected score observations. Phase 3 upgrade test now asserts head 017 with the original 016 fixture retained. PostgreSQL checks passed for SHA-256 deduplication, matching, historical lookup, exemptions, STIX preview and risk isolation.
- Added bounded operator-supplied offline ATT&CK extracts. Marked configured rules, disabled/revoked entries, observations and unknown validation separately. No remote catalog requested.
- Wired Sigma preview, long-window controls, evidence clipping, risk timeline, offline catalog import, hash indicators/exceptions and stop/recovery into existing panels. 1,460 locale keys and production build passed. Chromium on isolated 18086 passed login, preview, emergency activation, evidence and mobile overflow checks.
- Added cumulative PostgreSQL volume lab: 10k / 50k / 100k, expected 4 / 20 / 40 signals observed. First complete regression 251 passed. Recovery now retains two-person requirement captured on stop even if governance changes. Final rerun started.
- Final rerun 251 passed, 0 failed, 0 skipped in 120.06 seconds. Separate held-out replay confirmed 96 TP, 24 FP, 96 TN, 24 FN. The comparable queue benchmark showed slower worker throughput (369 vs 440 events/s). Docker unavailable. See docs/PHASE3_5.md for exact workloads, supported subsets, limitations and isolated startup.

## Phase 4 · Final hardening, release engineering and publication
- Branch v13/final-release from d04680c (Phase 3.5). Baseline regression 251 passed, 0 failed, 0 skipped. History preserved; no rewrites.
- Froze a new corpus before any detection change (9acbef8): 760 scenarios, 58,680 events, 20 categories, three organizations, Linux/Windows/OpenVPN, development/validation/final splits with SHA-256 fingerprints. Phase 3.5 reference recorded on all splits.
- Added explainable contextual scoring, long-window pressure dimensions and VPN authentication. Tuned on development only. Final split, every correlation enabled: precision 91.1%, recall 98.1%, F1 94.4%, FPR 9.6% (Phase 3.5: 62.1 / 73.9 / 67.5 / 45.0). Correlation off: 87.5 / 56.5. Reported both; defaults unchanged.
- Throughput regression 440→369 explained (one UPDATE per suppression candidate) and fixed: lab benchmark 378 → 412 events/s with context, 519 without. Load test then found correlation cost growing per distinct entity (fixed by skipping entities without alerts, identical evaluation output) and an insights/worker deadlock that failed a batch (fixed with FOR NO KEY UPDATE, regression test fails on the old lock). Load runs up to 500k: 0 failed batches, 0 duplicate events.
- Security review (docs/SECURITY_REVIEW_V13.md): V13-01 proxy limits and V13-05 login 500 fixed with regression tests; tenant scoping of new caches tested; bandit, pip-audit, npm audit clean.
- Reliability: Redis/PostgreSQL/API restarts, worker SIGKILL mid-batch (24,000 events, 0 duplicates, audit intact), graceful stops.
- Migration: fresh, repeated, interrupted (rolled back fully), wrong stamps (015 re-applies idempotently, 009 refused), upgrades from Phase 2/3/3.5 and V12.0.2; V12.0.2 backup → V13 restore rehearsal.
- Backup/restore scripts for bash and PowerShell with matching keys; tested with PowerShell 7 on Linux (not on Windows PowerShell 5.1).
- Browser: 10 languages × 2 themes × 5 widths on dashboard, incidents and intelligence, plus 12 pages × 5 widths in English: 0 overflow, 0 console or HTTP errors. Screenshots in docs/screenshots/v13 (synthetic DEMO data).
- Isolated final install: project cs13final, web port 18087, origin http://localhost:18087, all services healthy, ready true.
- Docs: English README, architecture with Mermaid, evaluation, ATT&CK coverage, backup/DR, Windows upgrade rehearsal, release notes, security and contribution guides, templates, Dependabot.
- Open: no license file chosen (owner decision); 8 of 10 languages without native review; backend texts Turkish only; no TAXII; not tested on Docker Desktop for Windows.
- Published to GitHub: PR #1 merged into main (a8497fb) with CI green. The 1,000,000-event run did not complete (test host restarted after the 500,000 stage). Tag, release, repository description, topics and visibility need the owner: the publishing session has no permission for them.

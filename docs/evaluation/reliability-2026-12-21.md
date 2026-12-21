# Reliability checks — 21 December 2026

Environment: isolated Compose project `cs13final` (web port 18087), built from
`v13/final-release`, single API, single worker, synthetic data only. Scripts were
run from the host with `docker compose` and `curl`; results below are copied from
their output.

| Check | Method | Result |
|---|---|---|
| Redis outage | `docker compose stop redis` | `/api/livez` 200, `/api/ready` 503, authenticated `/api/me` 503 (fails closed, no 500). After `start redis` the stack was ready again within one probe interval; the existing session stayed valid. |
| PostgreSQL restart | `docker compose restart db` | `/api/ready` 503 during restart, ready again afterwards; session cookie still valid (`/api/me` 200). |
| API restart | `docker compose restart api` | Ready again after 1.6 s. |
| API graceful stop | `docker compose stop -t 30 api` | Stopped in 0.7 s with exit code 0; ready again 1.6 s after start. |
| Worker SIGKILL mid-batch | 6 × 4,000-line batches + 1 duplicate delivery (same `Idempotency-Key`), then `docker kill -s KILL` on the worker while one batch was `processing` | Duplicate delivery accepted (202) without creating a new batch. After restart, every batch reached `done` after 132 s (the killed batch waited for its 120 s lease to expire, `CS_LEASE_SECONDS`). 24,000 new events (exactly the input), 0 duplicate events, 0 duplicate alert groups, 0 response actions recorded twice, audit chains intact. |
| Worker graceful stop | 3 × 4,000-line batches, `docker compose stop -t 30 worker` | Worker logged `worker stopped`, exit code 0 after 1.6 s; the batch in progress was handed back, remaining batches stayed `queued`; after start all `done` in 8 s; 12,000 new events, 0 duplicates. |
| Insights restart | `docker compose restart insights` | Back to healthy; other services unaffected. |

Not covered: multiple API or worker replicas, network partitions between
containers, disk-full conditions, PostgreSQL failover, and Windows Docker Desktop
sleep/resume. A crashed worker delays its in-flight batch by up to one lease
period (default 120 s); lowering `CS_LEASE_SECONDS` shortens that window but
increases heartbeat traffic.

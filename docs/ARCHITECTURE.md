# Architecture (V13.0.0)

Turkish version (older, V10 level of detail): [ARCHITECTURE.tr.md](ARCHITECTURE.tr.md).

## Services

```mermaid
flowchart LR
  browser([Browser]) -->|HTTPS via your reverse proxy| web
  subgraph compose["Docker Compose project"]
    web["web<br/>nginx 1.28: static UI,<br/>/api reverse proxy,<br/>security headers, body limits"]
    api["api<br/>FastAPI REST + /api/live WebSocket"]
    worker["worker<br/>parsing, detection, context scoring,<br/>correlation, response policies"]
    insights["insights<br/>Isolation Forest anomaly analysis"]
    redis[("redis<br/>rate limits, pub/sub")]
    db[("PostgreSQL 16<br/>row level security")]
    keys["keys (one-shot)<br/>generates DB passwords,<br/>data and signing keys"]
    migrate["migrate (one-shot)<br/>schema validation +<br/>Alembic as owner role"]
  end
  web --> api
  api <--> redis
  api -->|role shield| db
  worker -->|role shield| db
  insights -->|role shield| db
  worker --> redis
  insights --> redis
  migrate -->|owner role| db
  keys -.-> db
  keys -.-> migrate
```

- The web port is published on `127.0.0.1` only (`CS_WEB_PORT`, default 8080).
  Put a TLS-terminating reverse proxy in front for remote access and set
  `ORIGIN` to its `https://` address.
- `migrate` runs before the application services. It checks that the
  existing schema matches the recorded Alembic revision and refuses to
  continue on a mismatch; it never stamps around errors.
- Volumes: `data` (PostgreSQL), `owner` and `client` (database passwords,
  data encryption key, audit signing key), `monitor` (metrics token). Back
  them up together (see [BACKUP_RECOVERY.md](BACKUP_RECOVERY.md)).
- Optional `monitoring` profile: Prometheus and Grafana.

## Ingestion and detection pipeline

```mermaid
sequenceDiagram
  participant S as Log source
  participant A as api
  participant D as PostgreSQL
  participant W as worker
  participant I as insights
  S->>A: POST /api/ingest (key or session, Idempotency-Key)
  A->>D: raw_logs + ingestion_batches (one transaction)
  A-->>S: 202 batch id (same id on replay)
  W->>D: claim batch (FOR UPDATE SKIP LOCKED, lease + heartbeat)
  W->>D: parse → events (UTC, common schema)
  W->>W: rules: authentication, web, analytics, IOC, custom
  W->>W: context scoring (explained ± factors)
  W->>D: alerts + alert_events, incidents, risk
  W->>W: correlation and long-window pressure (if enabled)
  W->>D: response policies → response_actions (dry-run / approval)
  W->>A: Redis pub/sub → /api/live refresh
  I->>D: hourly IP buckets → anomaly scores, behavioral_anomaly alerts
```

- A crashed worker's batch is requeued when its lease expires (default 120 s);
  retries use exponential backoff and end in a dead-letter state. Replays with
  the same `Idempotency-Key` return the original batch.
- Alerts are deduplicated per rule, dimension and key while their incident is
  open; new evidence is linked to the existing alert.
- Context scoring (`backend/app/auth_context.py`) adds signed, explained
  points for authentication alerts (familiar account/source, routine
  administration, usual hours, unfamiliar session, critical asset). It
  changes severity, never whether an alert exists.

## Tenancy

```mermaid
flowchart TB
  req[Request with session] --> mw[Middleware: resolve user + organization]
  mw --> tx["Transaction: set_config('app.org', org, true)"]
  tx --> q[Queries as role shield]
  q --> rls{"RLS policy<br/>org_id = cs_org()"}
  rls -->|match| rows[Rows of this organization]
  rls -->|no context| none[No rows, writes rejected]
```

Every tenant table has `FORCE ROW LEVEL SECURITY`. A connection without an
organization context sees nothing and cannot write. The few global tables
(`ingestion_keys`, `audit_log`, plus the global user and organization tables) are filtered explicitly in the
endpoints and covered by tests. Per-transaction caches (suppressions, asset
criticality, context history) are keyed by organization; see
`backend/tests/test_v13_security.py`.

## Data model highlights

| Table | Purpose |
|---|---|
| `raw_logs`, `ingestion_batches` | Immutable received lines and queue state |
| `events` | Parsed events in a common schema (`occurred_at`, `src_ip`, `account`, `host`, `action`, `outcome`) |
| `alerts`, `alert_events` | Alerts with score, severity, confidence, risk and `details` (explanation, context factors); links to evidence events |
| `incidents`, `incident_history` | Cases, lifecycle and append-only history |
| `response_policies`, `response_actions`, `ip_restrictions` | Policies, requested/approved actions, exportable block list |
| `audit_log` | Append-only, hash-chained per organization, verified daily |
| `assets`, `iocs`, `stix_objects` | Inventory and threat intelligence |

The schema is versioned with Alembic (revisions 001–017). `schema_v*`
modules are frozen snapshots for their migration.

## Frontend

React 19, TypeScript and Vite; no chart library (SVG charts). Hash routing
(`#incidents/42`, `#intel/ip/203.0.113.7`). Interface text goes through
`ui()` with ten locale files (`frontend/src/locales`); Arabic switches the
document to right-to-left. `npm run build` checks that every locale has every
key with the same placeholders. Some texts produced by the backend
(explanations, risk factor descriptions, audit details) are still Turkish
only.

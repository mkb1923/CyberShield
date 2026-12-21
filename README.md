# CyberShield

CyberShield is a self-hosted, multi-tenant security monitoring and incident
response platform. It ingests authentication, web and system logs, detects
credential attacks, web attack signatures and behavioural deviations, explains
every score it assigns, groups alerts into incidents and gives analysts an
investigation and response workspace with approvals and an audit trail.

> **Status — 13.0.0.** Evaluated on a frozen synthetic corpus, load-tested to
> 500,000 events on one machine, and upgrade-rehearsed from V12.0.2 and the V13
> phase builds. It has **not** had an independent security audit and has not
> been validated on real production traffic. Read
> [Known limitations](#known-limitations) before using it with real data.

Türkçe: [README.tr.md](README.tr.md) (older, V10 level).

![SOC dashboard](docs/screenshots/v13/dashboard-dark.jpg)

| | |
|---|---|
| ![Incident investigation](docs/screenshots/v13/incident-investigation.jpg) | ![Threat hunting](docs/screenshots/v13/hunting.jpg) |
| ![Response center](docs/screenshots/v13/soar-response.jpg) | ![Light theme](docs/screenshots/v13/dashboard-light.jpg) |
| ![Arabic, right-to-left](docs/screenshots/v13/arabic-rtl-dark.jpg) | ![Mobile](docs/screenshots/v13/mobile-dashboard.jpg) |

All screenshots use the synthetic DEMO organization (RFC 5737 addresses).

## Contents

- [Features](#features)
- [Measured results](#measured-results)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Windows](#windows)
- [Sending logs](#sending-logs)
- [Configuration](#configuration)
- [Enabling correlation](#enabling-correlation)
- [Roles](#roles)
- [Security model](#security-model)
- [Backup, restore and upgrades](#backup-restore-and-upgrades)
- [Development and tests](#development-and-tests)
- [Known limitations](#known-limitations)
- [Documentation](#documentation)
- [License](#license)

## Features

**Detection**

- Authentication: brute force, password spraying, credential stuffing,
  success after failures, sign-in from a new source, unusual hours, account
  volume, privilege changes, administrative tampering, service installs.
- Long-window pressure (opt-in): slow failures on one account, slow spraying
  from one source, many accounts failing on one host.
- Web: SQL injection, XSS and path traversal signatures, request floods,
  401/403 bursts, sensitive path probes.
- Threat intelligence: verified indicators (IP, CIDR, domain, URL, user agent,
  account, SHA-256 file hash), STIX 2.1 bundle preview and import, an offline
  ATT&CK catalog import, and a heuristic MITRE ATT&CK mapping.
- Sigma: preview of a bounded, normalized subset of Sigma rules against the
  built-in engine (no arbitrary YAML objects, no code).
- Behaviour: Isolation Forest anomaly analysis of hourly IP buckets.
- Correlation (off by default): multi-stage authentication, one source against
  many accounts, account risk escalation, admin activity, cross-source,
  recurring activity, baseline shift; with suppression and rule quality.
- Custom rules: declarative JSON (no code execution), versioned, testable with
  synthetic events.

**Explainable scoring (new in V13).** Every authentication alert carries the
factors that moved its score, for example *familiar account and network with
prior successful sign-ins −45* or *success from an unfamiliar source +10*.
Context changes severity, never whether an alert is stored.

**Investigation and response**

- Incidents with lifecycle, owner, SLA, tasks, links, merge, escalation,
  timeline, evidence, entity graph, handover summary and post-incident review.
- Threat hunting with a parameterised condition builder (no raw SQL), saved
  and shared searches, CSV export.
- Defensive playbooks and response policies. Dry-run is the default; IP
  restriction and account protection need administrator approval; separation
  of duties is configurable. An emergency stop freezes every automatic and
  manual action. CyberShield never changes external systems.

**Platform**

- Organizations isolated with PostgreSQL row level security.
- TOTP MFA (enforceable per organization), recovery codes, optional OIDC,
  session management, re-authentication for sensitive actions.
- Hash-chained audit log with daily verification and signed export bundles.
- Durable queue with leases, retries, dead letters and idempotent ingestion.
- Prometheus metrics, health/readiness endpoints, optional Grafana profile.
- Interface in English, Turkish, German, French, Spanish, Portuguese, Russian,
  Simplified Chinese, Japanese and Arabic (right-to-left), dark and light
  themes, responsive down to 390 px.

## Measured results

All numbers are from synthetic data on one 4-core machine, 21 December 2026.
Details and raw result files: [docs/EVALUATION.md](docs/EVALUATION.md),
[docs/evaluation/](docs/evaluation/).

**Detection** — frozen held-out split, 520 scenarios, 35,291 events, three
organizations (positive = an alert of Medium severity or higher):

| Configuration | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| V13.0.0, every correlation enabled | 91.1% | 98.1% | 94.4% | 9.6% |
| V13.0.0, suggested correlation set (no `auth_pressure`) | 87.9% | 58.5% | 70.2% | 8.1% |
| V13.0.0, correlation off (fresh install default) | 87.5% | 56.5% | 68.7% | 8.1% |
| Phase 3.5 (previous build), every correlation enabled | 62.1% | 73.9% | 67.5% | 45.0% |

The 90%+ figures need **every** correlation enabled, including
`auth_pressure`; see [Enabling correlation](#enabling-correlation). The corpus
was written by us; these numbers show behaviour on our scenarios, not
real-world detection rates.

**Load** (isolated Compose stack, one worker, every correlation enabled,
mostly routine sign-ins from 2,000 accounts):

| Events stored | Worker throughput in stage | Failed batches | Duplicate events | Alerts API p95 | Hunt (30 days, one account) p50 |
|---|---|---|---|---|---|
| 10,000 | 740 events/s | 0 | 0 | 24 ms | 37 ms |
| 50,000 | 403 events/s | 0 | 0 | 39 ms | 97 ms |
| 100,000 | 214 events/s | 0 | 0 | 62 ms | 190 ms |
| 250,000 | 276 events/s | 0 | 0 | 39 ms | 378 ms |
| 500,000 | 218 events/s | 0 | 0 | 53 ms | 614 ms |

Throughput falls as history grows because correlation and baselines query
each entity's history. See [docs/evaluation/load-2026-12-21.md](docs/evaluation/load-2026-12-21.md)
for the alert-storm case; 1,000,000 events were not completed and are not claimed.

**Reliability**: Redis and PostgreSQL restarts, API restarts, a worker killed
mid-batch and graceful stops all recovered with no lost or duplicated events
([report](docs/evaluation/reliability-2026-12-21.md)).

## Architecture

```mermaid
flowchart LR
  browser([Browser]) --> web["web (nginx)"]
  web --> api["api (FastAPI)"]
  api <--> redis[(Redis)]
  api --> db[(PostgreSQL 16 + RLS)]
  worker["worker: parse, detect,<br/>score, correlate, respond"] --> db
  insights["insights: anomaly analysis"] --> db
  migrate["migrate: validate + Alembic"] --> db
```

Details, the pipeline sequence and the tenancy model:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

Requirements: Docker with Compose v2, 4 GB RAM, a free local port.

```sh
git clone https://github.com/mkb1923/CyberShield.git
cd CyberShield
cp .env.example .env            # optional; defaults are for local use
docker compose up -d --build --wait
docker compose exec api python -m app.bootstrap          # first admin (asks for a password)
docker compose run --rm migrate python -m app.maintenance platform-admin <admin-name>
docker compose exec api python -m app.demo --admin <admin-name>   # optional DEMO organization
```

Open <http://localhost:8080>. The web port is bound to `127.0.0.1` only. To
run next to another installation, choose another port and matching origin:

```sh
CS_WEB_PORT=18087 ORIGIN=http://localhost:18087 docker compose -p cs13final up -d --build --wait
```

Behind a TLS-inspecting corporate proxy, pass its CA as a build secret
(verification stays on):

```sh
EXTRA_CA_FILE=/path/to/corporate-ca.pem docker compose -f compose.yaml -f compose.ca.yaml up -d --build
```

Usernames are 3–50 ASCII letters, digits, `.`, `-` or `_`; passwords are
12–128 characters and must not contain the username.

## Windows

Install Docker Desktop (WSL 2 backend) and use PowerShell 7:

```powershell
git clone https://github.com/mkb1923/CyberShield.git C:\CyberShield
cd C:\CyberShield
$env:CS_WEB_PORT = "18087"; $env:ORIGIN = "http://localhost:18087"
docker compose -p cs13final up -d --build --wait
docker compose -p cs13final exec api python -m app.bootstrap
docker compose -p cs13final run --rm migrate python -m app.maintenance platform-admin admin
start http://localhost:18087
```

Later starts: `docker compose -p cs13final up -d` (with the same `CS_WEB_PORT` and
`ORIGIN`). Stop: `docker compose -p cs13final stop`. Never use `down -v` on an
installation whose data you want to keep.

Upgrading an existing installation: rehearse it first on a restored copy with
[docs/UPGRADE_WINDOWS.md](docs/UPGRADE_WINDOWS.md).

## Sending logs

- **Interface:** Logs & events → upload a file (up to 1 MiB, 5,000 lines).
- **API:** create a source key (Logs & events → Log sources), then:

  ```sh
  curl -X POST "http://localhost:8080/api/ingest?kind=linux" \
       -H "Authorization: Bearer <source key>" \
       -H "Idempotency-Key: host1-2026-12-20-0001" \
       -H "Content-Type: text/plain" --data-binary @auth.log
  ```

  Kinds: `linux`, `nginx`, `apache`, `json`, `csv`, `syslog`, `windows`,
  `auditd`, `firewall`, `vpn`, `cloudtrail`, `gcp_audit`, `app_auth`.
  Synthetic samples are in [samples/connectors/](samples/connectors/).
- **Windows Security events** (PowerShell, with rights to read the Security log):

  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4732} -MaxEvents 2000 |
    ForEach-Object { $_ | Select-Object Id,MachineName,@{n='TimeCreated';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Properties |
      ConvertTo-Json -Depth 4 -Compress } | Set-Content -Encoding utf8NoBOM security.jsonl
  ```

## Configuration

Environment variables (see `.env.example`):

| Variable | Default | Meaning |
|---|---|---|
| `CS_WEB_PORT` | `8080` | Local port of the web service (bound to 127.0.0.1) |
| `ORIGIN` | `http://localhost:8080` | Exact browser origin; writes from any other `Origin` are rejected |
| `TRUST_PROXY` | `1` | Take the client IP from nginx's `X-Real-IP` |
| `APP_VERSION` | `13.0.0` | Version shown on the System page |
| `INTEL_FILE` | empty | Local indicator file (verified indicators) |
| `IP_FEED` | empty | Local IP location/reputation map |
| `CS_EXTERNAL_NOTIFICATIONS` | `0` | Must be `1` for webhook/e-mail delivery (channels are also off by default) |
| `CS_LEASE_SECONDS` | `120` | Worker lease; a crashed worker's batch is retried after this |
| `CS_SMTP_*` | empty | SMTP (STARTTLS) for the e-mail channel |

Thresholds, allow lists, correlation, response policies, dry-run, protected
networks and retention are managed in the interface and stored per
organization.

## Enabling correlation

Correlation is off on a fresh install and after an upgrade, so an upgrade does
not change alert volumes. To get the detection quality measured above, an
administrator opens **Detection rules → Correlation rules** and enables every
rule, including *Long-window authentication activity* (`auth_pressure`).
Watch the alert volume for a few days; suppressions and the rule quality table
help tune it. Context scoring is on by default and can be switched off per
organization in the detection rule settings.

## Roles

| Action | Viewer | Analyst | Admin |
|---|:-:|:-:|:-:|
| Read dashboards, logs, alerts, incidents, intelligence, reports | ✓ | ✓ | ✓ |
| Work incidents (notes, evidence, tasks, links, merge, escalate), hunt, request response actions | | ✓ | ✓ |
| Approve/reject actions, detection rules, users, sources and keys, channels, retention, governance | | | ✓ |
| Create organizations and add members | | | platform administrator |

Roles are per organization. Full endpoint matrix:
[docs/PERMISSIONS.md](docs/PERMISSIONS.md).

## Security model

- Argon2id passwords; TOTP MFA; opaque `HttpOnly` session cookies with a
  15-minute idle and 8-hour absolute timeout; session key rotation on
  organization switch.
- CSRF protection: exact `Origin` match plus an `X-CSRF: 1` header.
- Rate limits per IP: 10 sign-in attempts and 240 API requests per minute,
  120 ingestion requests per minute.
- Row level security for every tenant table; least-privilege database role;
  migrations only as the owner role.
- Append-only, hash-chained audit log.
- nginx adds CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`,
  `Permissions-Policy` and COOP; body limits mirror the API's limits.
- Containers run with `no-new-privileges`; application containers run as a
  non-root user without Linux capabilities.

The V13 internal review, its fixes and residual risks:
[docs/SECURITY_REVIEW_V13.md](docs/SECURITY_REVIEW_V13.md). Report
vulnerabilities privately: [SECURITY.md](SECURITY.md).

## Backup, restore and upgrades

```sh
scripts/backup-stack.sh <project> backups/                       # Linux/macOS
CS_WEB_PORT=18099 scripts/restore-stack.sh backups/<dir> <new-project>
```

```powershell
.\scripts\backup-stack.ps1 -Project <project> -OutDir D:\CyberShieldBackups
.\scripts\restore-stack.ps1 -Backup D:\CyberShieldBackups\<dir> -Project <new-project> -WebPort 18099
```

A backup contains the database, the application role and the key volumes;
restore only ever creates a new project. See
[docs/BACKUP_RECOVERY.md](docs/BACKUP_RECOVERY.md) and
[docs/UPGRADE_WINDOWS.md](docs/UPGRADE_WINDOWS.md). Upgrades from V12.0.2
(revision 016) and from the V13 phase builds to 13.0.0 (revision 017) were
rehearsed; `migrate` refuses to run on a schema that does not match its
recorded revision.

## Development and tests

```sh
cd backend
pip install -r dev.txt
ruff format --check . && ruff check .
CS_PG_URL=postgresql+psycopg://postgres:<password>@127.0.0.1/postgres python -m pytest -q
cd ../frontend && npm ci && npm run build
```

The suite (264 tests at release) includes PostgreSQL row level security,
multi-worker, migration, security regression and context scoring tests. The
end-to-end browser test is `tests/e2e/run.sh` (isolated Compose project).
GitHub Actions runs a Git history secret scan, Ruff, pytest with PostgreSQL,
pip-audit, npm audit, the frontend build and the end-to-end test. Contribution
rules: [CONTRIBUTING.md](CONTRIBUTING.md).

## Known limitations

- **Evidence base.** Detection was measured on our own synthetic corpus, not
  on real traffic. Web and Windows persistence rules are covered by tests but
  not by the held-out corpus. ATT&CK coverage is partial and heuristic
  ([docs/ATTACK_COVERAGE.md](docs/ATTACK_COVERAGE.md)).
- **Correlation off by default.** A fresh install measures about 57% recall on
  the held-out split until correlation is enabled.
- **Scale.** One worker processes about 200–700 events/s depending on history
  size; throughput declines as entity history grows. Tested up to 500,000
  events; multiple API replicas and long soak tests were not tested.
- **Localization.** English and Turkish were reviewed; the other eight
  languages are machine-assisted and not reviewed by native speakers. Some
  backend-generated texts (explanations, risk factors, audit details) are
  Turkish only.
- **No TAXII client** and no external reputation service; STIX bundles are
  imported from files. Domain/URL/user-agent indicators use substring
  matching. Only a subset of Sigma is supported.
- **Response** produces lists and approvals; pushing blocks to firewalls or
  locking accounts is the operator's job.
- **Audit integrity** relies on a local hash chain; someone with the database
  owner role could rewrite it. Export chain heads regularly.
- **Windows**: the PowerShell backup/restore scripts were tested with
  PowerShell 7 on Linux, not yet on Windows PowerShell 5.1 or Docker Desktop.
- No independent security audit or penetration test.

## Documentation

| Document | Content |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Services, pipeline, tenancy (Mermaid) |
| [docs/EVALUATION.md](docs/EVALUATION.md) | Detection evaluation method and results |
| [docs/ATTACK_COVERAGE.md](docs/ATTACK_COVERAGE.md) | ATT&CK mapping vs tested vs observed |
| [docs/SECURITY_REVIEW_V13.md](docs/SECURITY_REVIEW_V13.md) | V13 security review |
| [docs/BACKUP_RECOVERY.md](docs/BACKUP_RECOVERY.md) | Backup and restore |
| [docs/UPGRADE_WINDOWS.md](docs/UPGRADE_WINDOWS.md) | Safe upgrade rehearsal on Windows |
| [docs/evaluation/](docs/evaluation/) | Throughput, load, reliability, upgrade results |
| [docs/RELEASE_NOTES_V13.md](docs/RELEASE_NOTES_V13.md) | Release notes |
| [docs/DETECTIONS.md](docs/DETECTIONS.md), [docs/API.md](docs/API.md), [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/IDENTITY.md](docs/IDENTITY.md), [docs/PERMISSIONS.md](docs/PERMISSIONS.md), [docs/OBSERVABILITY.md](docs/OBSERVABILITY.md) | Reference (mostly Turkish) |
| [CHANGELOG.md](CHANGELOG.md) | Version history |

## License

No license has been chosen for this repository yet. Until a license file is
added, the default copyright rules apply: you may view the code, but no
permission to use, modify or distribute it is granted.

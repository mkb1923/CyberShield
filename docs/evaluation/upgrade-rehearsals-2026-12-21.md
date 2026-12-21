# Upgrade and migration rehearsals — 21 December 2026

Every rehearsal used its own Compose project, port and volumes on a test host.
No existing installation, volume or database was touched; the user's
installations on 8080, 18080 and 18084–18086 are on another machine and were
never contacted.

Method for each source version: build and start the old code, create an
admin, ingest a small synthetic authentication sample, record row counts and
the Alembic revision, stop the application services, start the V13.0.0 code
on the same project (same volumes), then compare.

| Source | Revision before → after | Row counts | RLS policies | Audit chain | Sign-in | `/api/ready` |
|---|---|---|---|---|---|---|
| Fresh install (V13.0.0) | — → 017 | — | 41 | intact | 200 | true |
| V13 Phase 3.5 (`d04680c`) | 017 → 017 | identical | 41 → 41 | intact | 200 | true |
| V13 Phase 3 (`5f7bd35`) | 016 → 017 | identical | 40 → 41 | intact | 200 | true |
| V13 Phase 2 (`0a48b73`) | 016 → 017 | identical | 40 → 41 | intact | 200 | true |
| V12.0.2 (supplied archive) | 016 → 017 | identical | 40 → 41 | intact | 200 | true |
| V12.0.2 via backup → restore into a new project (`scripts/backup-stack.sh` / `restore-stack.sh`) | 016 → 017 | identical | — | intact | 200 | true; the source V12 stack stayed at 016 |

Repeated and abnormal runs:

| Case | Result |
|---|---|
| `migrate` run again on a 017 database | exit 0, no changes |
| Database at 017 stamped back to 015 | exit 0; 016 and 017 re-applied idempotently, back at 017, data unchanged. Documented: re-running newer migrations over an existing schema is safe for 016/017. |
| Database at 017 stamped to 009 | exit 255, "Schema mismatch at 009 … refused"; nothing applied. After restoring the correct stamp, `migrate` succeeded and the data was intact. |
| Interrupted run | `migrate` killed (SIGKILL) one second into a fresh install: no table and no `alembic_version` remained (the run is one transaction under an advisory lock). Running `migrate` again: exit 0, revision 017, 41 RLS policies. |

The wrong-stamp cases were created deliberately on a disposable test
database to prove that `migrate` refuses instead of continuing; never edit
`alembic_version` on a real installation.

Not covered: upgrades from versions older than V12.0.2 directly to 13.0.0 on
Docker (the Alembic chain 001–017 is covered by the PostgreSQL migration tests),
and upgrades on Docker Desktop for Windows.

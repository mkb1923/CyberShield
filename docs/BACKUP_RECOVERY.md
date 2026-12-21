# Backup and disaster recovery

V13 ships two pairs of scripts that back up a whole Compose project (database,
roles and key volumes) and restore it into a **new** project:

| Platform | Backup | Restore |
|---|---|---|
| Linux / macOS (bash) | `scripts/backup-stack.sh <project> [out-dir]` | `CS_WEB_PORT=<port> scripts/restore-stack.sh <backup-dir> <new-project>` |
| Windows (PowerShell 7 recommended) | `.\scripts\backup-stack.ps1 -Project <project> [-OutDir <dir>]` | `.\scripts\restore-stack.ps1 -Backup <dir> -Project <new-project> [-WebPort <port>]` |

Both pairs produce and accept the same folder layout:

| File | Content |
|---|---|
| `db.dump` | `pg_dump -Fc` of the `shield` database |
| `roles.sql` | the `shield` application role from `pg_dumpall --roles-only` |
| `keys.tgz` | the `owner`, `client` and `monitor` volumes (database passwords, data encryption key, audit signing key, metrics token) with numeric ownership |
| `SHA256SUMS` | checksums of the three files above |
| `manifest.json` | project, Alembic revision, row counts per table, time |

The older `scripts/backup.sh` (database-only dump verified in a temporary
database) is still available; it does not include the keys.

## Guarantees and limits

- Backup is read-only for the running stack.
- Restore never writes into an existing project: it refuses when any volume
  of the target project exists.
- Restore uses `pg_restore --single-transaction --exit-on-error`, then starts
  the stack so `migrate` validates the schema and applies only newer
  revisions. It compares row counts with the manifest (the audit log may grow
  by the restore's own entries) and runs `app.maintenance audit-verify`.
- Keys and data must be restored together. A database restored with
  different keys cannot decrypt MFA secrets or verify signed audit bundles.
- Backups are not encrypted by the scripts. Store them on encrypted media,
  never in Git (`backups/`, `*.dump` and `keys.tgz` are ignored).
- Scheduling, retention and off-site copies are the operator's job.

## Tested (21 December 2026)

| Test | Result |
|---|---|
| bash backup of a V13 stack → restore into a new project | counts match, audit chains intact, `/api/ready` true, existing admin can sign in |
| PowerShell 7 (Linux) backup of a V13 stack → PowerShell restore | counts match, audit chains intact, ready |
| bash backup of a running **V12.0.2** stack (revision 016) → restore with V13 code | migrated 016 → 017, counts match, audit intact, admin sign-in 200, V12 stack unchanged at 016 |
| restore into a project that already has volumes | refused before any change |

Not tested: Windows PowerShell 5.1, Docker Desktop for Windows, very large
databases (the largest restore tested was about 30,000 events).

The restore test found one bug (V13-05 in
[SECURITY_REVIEW_V13.md](SECURITY_REVIEW_V13.md)): signing in from a new
address returned HTTP 500. It is fixed and covered by a regression test.

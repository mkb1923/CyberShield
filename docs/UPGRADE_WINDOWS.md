# Rehearsing the V13 upgrade on Windows

This guide upgrades a **copy** of an existing installation, never the
installation itself. You take a backup of the running stack, restore it into a
new, isolated Compose project with the V13 code, and check it there. The
original stack keeps running unchanged on its own port and volumes.

Tested path (21 December 2026, Linux host with Docker 28 and PowerShell 7.7;
the same scripts run on Windows): a running V12.0.2 stack at revision 016 was
backed up with the V13 scripts, restored into a new project with V13 code,
migrated 016 → 017, row counts matched, audit chains were intact, the original
admin could sign in, and the V12 stack was still at revision 016 afterwards.
The PowerShell scripts were tested with PowerShell 7 on Linux against V13
stacks; they have **not** been run on Windows PowerShell 5.1 or Docker Desktop
for Windows. Please report any difference you see there.

## Rules

- Never attach the production volumes (`data`, `owner`, `client`, `monitor`)
  to the test project. The restore script refuses to run if the target project
  already has volumes.
- Never run `docker compose down -v` on the production project.
- The backup folder contains the database **and** the keys that decrypt MFA
  secrets. Keep it out of Git (`backups/` is ignored) and delete it when done.
- Do not stamp Alembic revisions by hand. If `migrate` refuses, stop and keep
  the error output.

## 1. Prerequisites

- Docker Desktop with Compose v2, PowerShell 7 (`pwsh`) recommended.
- A free port for the rehearsal, for example `18099`. Existing installations
  on 8080, 18080 and 18084–18086 are not touched.
- The V13 code in a **new** folder:

  ```powershell
  git clone --branch v13.0.0 https://github.com/mkb1923/CyberShield.git C:\CyberShield-V13
  cd C:\CyberShield-V13
  ```

## 2. Find the production project name

```powershell
docker compose ls
```

The default project name of the V12 `compose.yaml` is `cybershield`. Use the
name shown for the installation you want to rehearse.

## 3. Back up the running installation (read-only)

```powershell
.\scripts\backup-stack.ps1 -Project cybershield -OutDir D:\CyberShieldBackups
```

The script only reads from the running containers (`pg_dump`, `pg_dumpall
--roles-only`, a tar of the key volumes). It writes `db.dump`, `roles.sql`,
`keys.tgz`, `SHA256SUMS` and `manifest.json` (revision and row counts) into a
time-stamped folder.

If your network uses a TLS-inspecting proxy, add
`-ComposeExtra '-f','compose.ca.yaml'` and set `EXTRA_CA_FILE` as described in
the README.

## 4. Restore into a new project with the V13 code

```powershell
.\scripts\restore-stack.ps1 -Backup D:\CyberShieldBackups\cybershield-cybershield-<time> -Project cs13rehearsal -WebPort 18099
```

The script verifies the checksums, creates the new project's volumes, puts the
**original keys** in place (so encrypted MFA secrets and audit signing keep
working), restores the dump in one transaction, starts the stack, lets
`migrate` validate the schema and apply only newer revisions, then compares
row counts with the manifest and verifies every audit chain. It stops at the
first error.

## 5. Check the rehearsal

- Open <http://localhost:18099> and sign in with an existing account.
- `docker compose -p cs13rehearsal -f compose.yaml logs migrate` should show
  `Running upgrade 016 -> 017` (or the revisions between your version and 017).
- System page: all components healthy, version 13.0.0.
- Spot-check incidents, alerts and users.
- Optional: enable correlation on the Detection rules page (see the README
  for the measured effect) and send a few test logs.

## 6. Clean up the rehearsal

```powershell
docker compose -p cs13rehearsal -f compose.yaml down        # keeps volumes
# Only for the rehearsal project, after you are done with it:
# docker compose -p cs13rehearsal -f compose.yaml down -v
```

Then delete the backup folder or move it to protected storage.

## 7. Upgrading production later

Only after a successful rehearsal, and with a fresh backup. Copy the `.env`
file of the old installation (if any) into the V13 folder first, so `ORIGIN`
and the web port stay the same.

```powershell
cd C:\CyberShield-V13
docker compose -p cybershield -f compose.yaml stop web api worker insights
docker compose -p cybershield -f compose.yaml up -d --build
docker compose -p cybershield -f compose.yaml logs migrate
```

`migrate` validates the existing schema before applying anything. If it
reports a schema mismatch it refuses to continue; restore the backup into a
rehearsal project and investigate instead of editing `alembic_version`.

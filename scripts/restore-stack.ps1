<#
.SYNOPSIS
  Restore a backup-stack backup into a NEW, isolated Compose project.

.DESCRIPTION
  Refuses to run when the target project already has volumes, so it never
  overwrites an installation. Verifies checksums, creates the project's
  volumes, restores the original keys, starts PostgreSQL, recreates the
  application role, restores the dump in one transaction (stops at the first
  error), starts the stack (migrate validates the schema), compares row counts
  and verifies the audit chains.

.EXAMPLE
  .\scripts\restore-stack.ps1 -Backup D:\CyberShieldBackups\cybershield-cs13final-20261221T193417Z -Project csrestore -WebPort 18099
#>
param(
  [Parameter(Mandatory = $true)][string]$Backup,
  [Parameter(Mandatory = $true)][string]$Project,
  [int]$WebPort = 18099,
  [string[]]$ComposeExtra = @()
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$src = (Resolve-Path $Backup).Path
$env:CS_WEB_PORT = "$WebPort"
if (-not $env:ORIGIN) { $env:ORIGIN = "http://localhost:$WebPort" }
function Invoke-Dc { docker compose -p $Project -f compose.yaml @ComposeExtra @args; if ($LASTEXITCODE) { throw "docker compose $args failed" } }
function Invoke-Sql([string]$q) { (Invoke-Dc exec -T db psql -X -U postgres -d shield -tAc $q | Out-String).Trim() }

foreach ($line in Get-Content (Join-Path $src "SHA256SUMS")) {
  $hash, $name = $line -split '\s+', 2
  if ((Get-FileHash -Algorithm SHA256 (Join-Path $src $name)).Hash.ToLower() -ne $hash) { throw "checksum mismatch: $name" }
}
if (docker volume ls -q --filter "label=com.docker.compose.project=$Project") {
  throw "project $Project already has volumes; choose a new project name"
}
Write-Host "Creating project $Project (web port $WebPort)..."
Invoke-Dc up --no-start | Out-Null
docker run --rm --network none `
  -v "${Project}_owner:/owner" -v "${Project}_client:/client" -v "${Project}_monitor:/monitor" `
  -v "${src}:/backup:ro" python:3.12-slim tar -C / --numeric-owner -xzf /backup/keys.tgz
if ($LASTEXITCODE) { throw "key restore failed" }
Invoke-Dc up -d --wait db | Out-Null
Write-Host "Restoring database..."
Invoke-Dc cp (Join-Path $src "roles.sql") db:/tmp/cs-roles.sql
Invoke-Dc cp (Join-Path $src "db.dump") db:/tmp/cs-restore.dump
Invoke-Dc exec -T db sh -c "psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres -f /tmp/cs-roles.sql && pg_restore -U postgres -d shield --single-transaction --exit-on-error /tmp/cs-restore.dump; rc=`$?; rm -f /tmp/cs-roles.sql /tmp/cs-restore.dump; exit `$rc"
Write-Host "Starting services..."
Invoke-Dc up -d --wait --wait-timeout 300 | Out-Null
Invoke-Dc ps -a

$manifest = Get-Content -Raw (Join-Path $src "manifest.json") | ConvertFrom-Json
$now = Invoke-Sql @"
SELECT json_build_object('organizations',(SELECT count(*) FROM organizations),'users',(SELECT count(*) FROM users),'memberships',(SELECT count(*) FROM memberships),'events',(SELECT count(*) FROM events),'alerts',(SELECT count(*) FROM alerts),'incidents',(SELECT count(*) FROM incidents),'audit_log',(SELECT count(*) FROM audit_log),'iocs',(SELECT count(*) FROM iocs))
"@ | ConvertFrom-Json
$bad = @()
foreach ($p in $manifest.counts.PSObject.Properties) {
  $have = $now.($p.Name)
  # The restored stack records its own startup in the audit log.
  if (($p.Name -eq "audit_log" -and $have -lt $p.Value) -or ($p.Name -ne "audit_log" -and $have -ne $p.Value)) { $bad += "$($p.Name): $($p.Value) -> $have" }
}
Write-Host ("revision {0} -> {1}" -f $manifest.revision, (Invoke-Sql "SELECT version_num FROM alembic_version"))
if ($bad) { throw "counts differ: $($bad -join ', ')" }
Write-Host "counts match"
Invoke-Dc run --rm --no-deps migrate python -m app.maintenance audit-verify
(Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$WebPort/api/ready").Content
Write-Host "Restored into $Project. Sign in at $env:ORIGIN with the original accounts."

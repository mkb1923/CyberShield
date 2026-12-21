<#
.SYNOPSIS
  CyberShield full backup of one Compose project: database, roles and keys.

.DESCRIPTION
  Same output as scripts/backup-stack.sh: db.dump, roles.sql, keys.tgz,
  SHA256SUMS and manifest.json in <OutDir>\cybershield-<project>-<UTC time>.
  Binary files are written by containers into a bind-mounted folder, never
  through the PowerShell pipeline (Windows PowerShell 5.1 would corrupt them).
  Read-only for the running stack. Treat the folder as a secret: the database
  and keys.tgz together allow decrypting MFA secrets.

.EXAMPLE
  .\scripts\backup-stack.ps1 -Project cs13final -OutDir D:\CyberShieldBackups
#>
param(
  [Parameter(Mandatory = $true)][string]$Project,
  [string]$OutDir = (Join-Path (Get-Location) "backups"),
  [string[]]$ComposeExtra = @()
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$dir = Join-Path $OutDir "cybershield-$Project-$stamp"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$dir = (Resolve-Path $dir).Path

function Invoke-Dc { docker compose -p $Project -f compose.yaml @ComposeExtra @args; if ($LASTEXITCODE) { throw "docker compose $args failed" } }
function Invoke-Sql([string]$q) { (Invoke-Dc exec -T db psql -X -U postgres -d shield -tAc $q | Out-String).Trim() }

foreach ($v in "owner", "client", "monitor") {
  docker volume inspect "${Project}_$v" *> $null
  if ($LASTEXITCODE) { throw "volume ${Project}_$v not found" }
}
Write-Host "Dumping database..."
Invoke-Dc exec -T db sh -c "pg_dump -U postgres --format=custom -f /tmp/cs-backup.dump shield && pg_restore --list /tmp/cs-backup.dump > /dev/null"
Invoke-Dc cp db:/tmp/cs-backup.dump (Join-Path $dir "db.dump")
Invoke-Dc exec -T db rm -f /tmp/cs-backup.dump
$roles = Invoke-Dc exec -T db pg_dumpall -U postgres --roles-only | Where-Object { $_ -match '^(CREATE|ALTER) ROLE shield( |;)' }
if (-not ($roles -match 'PASSWORD')) { throw "shield role not found" }
[IO.File]::WriteAllLines((Join-Path $dir "roles.sql"), [string[]]$roles)

Write-Host "Archiving keys..."
docker run --rm --network none `
  -v "${Project}_owner:/owner:ro" -v "${Project}_client:/client:ro" -v "${Project}_monitor:/monitor:ro" `
  -v "${dir}:/backup" python:3.12-slim tar -C / --numeric-owner -czf /backup/keys.tgz owner client monitor
if ($LASTEXITCODE) { throw "key archive failed" }

$rev = Invoke-Sql "SELECT version_num FROM alembic_version"
$counts = Invoke-Sql @"
SELECT json_build_object('organizations',(SELECT count(*) FROM organizations),'users',(SELECT count(*) FROM users),'memberships',(SELECT count(*) FROM memberships),'events',(SELECT count(*) FROM events),'alerts',(SELECT count(*) FROM alerts),'incidents',(SELECT count(*) FROM incidents),'audit_log',(SELECT count(*) FROM audit_log),'iocs',(SELECT count(*) FROM iocs))
"@
$sums = foreach ($f in "db.dump", "roles.sql", "keys.tgz") {
  "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 (Join-Path $dir $f)).Hash.ToLower(), $f
}
[IO.File]::WriteAllLines((Join-Path $dir "SHA256SUMS"), [string[]]$sums)
$size = @{}
foreach ($f in "db.dump", "roles.sql", "keys.tgz") { $size[$f] = (Get-Item (Join-Path $dir $f)).Length }
$manifest = [ordered]@{ project = $Project; created = $stamp; revision = $rev; counts = ($counts | ConvertFrom-Json); files = $size }
[IO.File]::WriteAllText((Join-Path $dir "manifest.json"), ($manifest | ConvertTo-Json -Depth 4))
Write-Host "OK $dir (revision $rev)"

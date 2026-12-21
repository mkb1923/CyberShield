#!/usr/bin/env bash
# CyberShield full backup of one Compose project: database, roles and keys.
#
#   scripts/backup-stack.sh <compose-project> [output-dir]
#
# Writes <output-dir>/cybershield-<project>-<UTC time>/ with
#   db.dump      pg_dump custom format of the "shield" database (owner role)
#   roles.sql    the application role "shield" with its SCRAM verifier only
#   keys.tgz     owner, client and monitor volumes (database passwords, the
#                Fernet data key for MFA secrets, metrics token)
#   manifest.json  revision, row counts, sizes and SHA-256 of every file
#
# The database and the keys belong together: MFA secrets cannot be decrypted
# without the matching data key. Treat the whole directory as a secret and
# store it encrypted, outside this machine. Backups are never written inside
# the repository (.gitignore also excludes backups/).
#
# Read-only for the running stack: nothing is stopped, changed or deleted.
set -euo pipefail
P="${1:?usage: backup-stack.sh <compose-project> [output-dir]}"
OUT="${2:-./backups}"
cd "$(dirname "$0")/.."
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DIR="$OUT/cybershield-$P-$STAMP"
umask 077
mkdir -p "$DIR"
# CS_COMPOSE_EXTRA="-f compose.ca.yaml" adds overrides (e.g. a proxy CA for builds).
dc() { docker compose -p "$P" -f compose.yaml ${CS_COMPOSE_EXTRA:-} "$@"; }
sql() { dc exec -T db psql -X -U postgres -d shield -tAc "$1"; }

for v in owner client monitor; do
  docker volume inspect "${P}_$v" >/dev/null 2>&1 || { echo "volume ${P}_$v not found" >&2; exit 1; }
done
dc exec -T db pg_isready -U postgres -d shield >/dev/null

echo "Dumping database..."
dc exec -T db pg_dump -U postgres --format=custom shield > "$DIR/db.dump"
dc exec -T db pg_restore --list < "$DIR/db.dump" > /dev/null
dc exec -T db pg_dumpall -U postgres --roles-only \
  | grep -E '^(CREATE|ALTER) ROLE shield( |;)' > "$DIR/roles.sql"
grep -q 'PASSWORD' "$DIR/roles.sql" || { echo "shield role not found" >&2; exit 1; }

echo "Archiving keys..."
docker run --rm --network none \
  -v "${P}_owner:/owner:ro" -v "${P}_client:/client:ro" -v "${P}_monitor:/monitor:ro" \
  python:3.12-slim tar -C / --numeric-owner -czf - owner client monitor > "$DIR/keys.tgz"

REV="$(sql 'SELECT version_num FROM alembic_version')"
COUNTS="$(sql "SELECT json_build_object(
  'organizations',(SELECT count(*) FROM organizations),
  'users',(SELECT count(*) FROM users),
  'memberships',(SELECT count(*) FROM memberships),
  'events',(SELECT count(*) FROM events),
  'alerts',(SELECT count(*) FROM alerts),
  'incidents',(SELECT count(*) FROM incidents),
  'audit_log',(SELECT count(*) FROM audit_log),
  'iocs',(SELECT count(*) FROM iocs))")"
(cd "$DIR" && sha256sum db.dump roles.sql keys.tgz) > "$DIR/SHA256SUMS"
cat > "$DIR/manifest.json" <<EOF
{"project": "$P", "created": "$STAMP", "revision": "$REV",
 "counts": $COUNTS,
 "files": {"db.dump": $(stat -c %s "$DIR/db.dump"), "roles.sql": $(stat -c %s "$DIR/roles.sql"), "keys.tgz": $(stat -c %s "$DIR/keys.tgz")}}
EOF
echo "OK $DIR (revision $REV)"

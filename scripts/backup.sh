#!/usr/bin/env bash
# CyberShield PostgreSQL backup with an automatic restore check.
#
#   scripts/backup.sh [output-dir]
#
# Connection comes from the standard libpq variables (PGHOST, PGPORT, PGUSER,
# PGPASSWORD or PGPASSFILE). Use the database owner role so that row level
# security does not hide rows from pg_dump. Inside Compose:
#
#   docker compose exec db sh -c 'PGPASSWORD=$(cat /owner/postgres) \
#     PGUSER=postgres PGHOST=127.0.0.1 sh' < scripts/backup.sh
#
# The check restores the dump into a NEW temporary database
# (shield_restore_check_<timestamp>), compares row counts of the main tables
# with the source and drops the temporary database again. The source
# database is only read.
set -euo pipefail
SRC_DB="${SRC_DB:-shield}"
OUT="${1:-./backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILE="$OUT/cybershield-$SRC_DB-$STAMP.dump"
CHECK_DB="shield_restore_check_$STAMP"
TABLES="organizations users memberships raw_logs events alerts incidents audit_log assets detection_rules"
mkdir -p "$OUT"
umask 077

pg_dump --format=custom --no-owner --file="$FILE" "$SRC_DB"
pg_restore --list "$FILE" >/dev/null
sha256sum "$FILE" >"$FILE.sha256"

count() { psql -XAtq -d "$1" -c "SELECT count(*) FROM $2" 2>/dev/null || echo "-"; }
cleanup() { dropdb --if-exists "$CHECK_DB" >/dev/null 2>&1 || true; }
trap cleanup EXIT
createdb "$CHECK_DB"
pg_restore --no-owner --exit-on-error -d "$CHECK_DB" "$FILE"
status=0
for t in $TABLES; do
  a="$(count "$SRC_DB" "$t")"; b="$(count "$CHECK_DB" "$t")"
  printf '%-16s source=%-8s restored=%s\n' "$t" "$a" "$b"
  [ "$a" = "$b" ] || status=1
done
[ $status -eq 0 ] && echo "OK  $FILE ($(du -h "$FILE" | cut -f1)) restored and verified" \
  || echo "MISMATCH: row counts differ (writes during backup also cause this)" >&2
exit $status

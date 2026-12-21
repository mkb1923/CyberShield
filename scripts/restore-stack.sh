#!/usr/bin/env bash
# Restore a backup-stack.sh backup into a NEW, isolated Compose project.
#
#   CS_WEB_PORT=18099 scripts/restore-stack.sh <backup-dir> <new-project>
#
# Refuses to run if any volume of <new-project> already exists, so it can
# never overwrite an installation. Steps: verify checksums, create the
# project's volumes, put the original keys in place, start PostgreSQL,
# recreate the application role, restore the dump in one transaction (stops
# at the first error), start the stack (migrate validates the schema and
# applies only newer revisions), then compare row counts and verify the
# audit chains.
set -euo pipefail
SRC="${1:?usage: restore-stack.sh <backup-dir> <new-project>}"
P="${2:?usage: restore-stack.sh <backup-dir> <new-project>}"
cd "$(dirname "$0")/.."
SRC="$(cd "$SRC" && pwd)"
export CS_WEB_PORT="${CS_WEB_PORT:-18099}"
export ORIGIN="${ORIGIN:-http://localhost:$CS_WEB_PORT}"
# CS_COMPOSE_EXTRA="-f compose.ca.yaml" adds overrides (e.g. a proxy CA for builds).
dc() { docker compose -p "$P" -f compose.yaml ${CS_COMPOSE_EXTRA:-} "$@"; }
sql() { dc exec -T db psql -X -U postgres -d shield -tAc "$1"; }

(cd "$SRC" && sha256sum --quiet -c SHA256SUMS) || { echo "checksum mismatch" >&2; exit 1; }
if docker volume ls -q --filter "label=com.docker.compose.project=$P" | grep -q .; then
  echo "project $P already has volumes; choose a new project name" >&2
  exit 1
fi

echo "Creating project $P (web port $CS_WEB_PORT)..."
dc up --no-start >/dev/null
docker run --rm --network none -i \
  -v "${P}_owner:/owner" -v "${P}_client:/client" -v "${P}_monitor:/monitor" \
  python:3.12-slim tar -C / --numeric-owner -xzf - < "$SRC/keys.tgz"
dc up -d --wait db >/dev/null
echo "Restoring database..."
dc exec -T db psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres < "$SRC/roles.sql"
dc exec -T db pg_restore -U postgres -d shield --single-transaction --exit-on-error < "$SRC/db.dump"
echo "Starting services..."
dc up -d --wait --wait-timeout 300 >/dev/null
dc ps -a --format '{{.Service}} {{.Status}}'

python3 - "$SRC/manifest.json" "$(sql "SELECT json_build_object(
  'organizations',(SELECT count(*) FROM organizations),
  'users',(SELECT count(*) FROM users),
  'memberships',(SELECT count(*) FROM memberships),
  'events',(SELECT count(*) FROM events),
  'alerts',(SELECT count(*) FROM alerts),
  'incidents',(SELECT count(*) FROM incidents),
  'audit_log',(SELECT count(*) FROM audit_log),
  'iocs',(SELECT count(*) FROM iocs))")" "$(sql 'SELECT version_num FROM alembic_version')" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1]))
now, rev = json.loads(sys.argv[2]), sys.argv[3]
# The restored stack records its own startup in the audit log.
bad = {k: (v, now[k]) for k, v in manifest["counts"].items()
       if (now[k] < v if k == "audit_log" else now[k] != v)}
print("revision", manifest["revision"], "->", rev)
print("counts", "match" if not bad else f"DIFFER {bad}")
sys.exit(1 if bad else 0)
PY
dc run --rm --no-deps migrate python -m app.maintenance audit-verify
curl -fsS "http://127.0.0.1:$CS_WEB_PORT/api/ready" && echo
echo "Restored into $P. Sign in at $ORIGIN with the original accounts."

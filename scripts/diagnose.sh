#!/bin/sh
# Read-only diagnostics for a running Compose stack. Prints service state,
# health, migration revision, queue and worker status and recent errors.
# Changes nothing; secrets are never printed.
set -u
cd "$(dirname "$0")/.."
echo "== services"; docker compose ps
echo; echo "== health"; curl -sS http://127.0.0.1:8080/api/health; echo
echo; echo "== migration revision"
docker compose exec -T db sh -c 'psql -U postgres -d shield -tAc "SELECT version_num FROM alembic_version"' 2>&1
echo; echo "== queue (batches by state)"
docker compose exec -T db sh -c 'psql -U postgres -d shield -tAc "SELECT state, count(*) FROM ingestion_batches GROUP BY state"' 2>&1
echo; echo "== heartbeats (age in seconds)"
docker compose exec -T db sh -c "psql -U postgres -d shield -tAc \"SELECT service, round(extract(epoch FROM now() - at)) FROM heartbeats ORDER BY service\"" 2>&1
echo; echo "== recent errors (last 200 log lines per service)"
for s in api worker insights web; do
  n=$(docker compose logs --no-color --tail 200 "$s" 2>/dev/null | grep -c -E '"level": "(ERROR|CRITICAL)"|Traceback| 5[0-9][0-9] ')
  echo "$s: $n"
done
echo; echo "== disk"; docker system df 2>/dev/null | head -5

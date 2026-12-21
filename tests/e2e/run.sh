#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export COMPOSE_PROJECT_NAME="shieldci$RANDOM$$"
export CS_WEB_PORT="${CS_WEB_PORT:-18080}"
export ORIGIN="http://localhost:$CS_WEB_PORT"
trap 'docker compose down' EXIT
docker compose config --quiet
docker compose up -d --build --wait --wait-timeout 240
docker compose run --rm --no-deps migrate
docker compose restart api worker insights
docker compose up -d --wait --wait-timeout 240
curl --retry 20 --retry-delay 2 --retry-all-errors -fsS "$ORIGIN/" >/dev/null
E2E_PASSWORD=$(docker compose exec -T api python - < backend/tests/compose_check.py)
export E2E_PASSWORD
node tests/e2e/live.mjs

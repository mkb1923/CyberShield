#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export COMPOSE_PROJECT_NAME="shieldci$RANDOM$$"
export IP_FEED='{"192.0.2.41":{"location":"TR"}}'
export ORIGIN=http://localhost:8080
trap 'docker compose down -v' EXIT
docker compose config --quiet
docker compose up -d --build
curl --retry 20 --retry-delay 2 --retry-all-errors -fsS "$ORIGIN/" >/dev/null
E2E_PASSWORD=$(docker compose exec -T api python - < backend/tests/compose_check.py)
export E2E_PASSWORD
node tests/e2e/live.mjs

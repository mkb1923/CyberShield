#!/bin/sh
# CyberShield: build and start the Compose stack, wait for health, print the
# first-login hint. Does not delete volumes or touch other containers.
#   scripts/start.sh                 # core services
#   scripts/start.sh --monitoring    # + Prometheus and Grafana (127.0.0.1)
#   EXTRA_CA_FILE=ca.pem scripts/start.sh   # TLS-inspecting proxy (BuildKit secret)
set -eu
cd "$(dirname "$0")/.."
files="-f compose.yaml"
[ -n "${EXTRA_CA_FILE:-}" ] && files="$files -f compose.ca.yaml"
profile=""
[ "${1:-}" = "--monitoring" ] && profile="--profile monitoring"
[ -f .env ] || { cp .env.example .env; echo "Created .env from .env.example"; }
# shellcheck disable=SC2086
docker compose $files $profile up -d --build
echo "Waiting for the API to become healthy..."
i=0
until curl -fsS http://127.0.0.1:8080/api/health >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -gt 90 ] && { echo "API not healthy after 3 minutes; run scripts/diagnose.sh"; exit 1; }
  sleep 2
done
docker compose ps
echo
echo "CyberShield is up: http://127.0.0.1:8080"
echo "No user exists yet? Create the first admin:"
echo "  docker compose exec api python -m app.bootstrap"

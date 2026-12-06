#!/bin/sh
# Container entrypoint for single-service hosts (e.g. Render free tier): optional migrations, then the API.
set -eu
if [ "${CYBERFORT_MIGRATE_ON_START:-0}" = "1" ]; then
  alembic upgrade head
fi
# First-run owner for hosts without a shell. Does nothing once any user exists; remove the variables after.
if [ -n "${CYBERFORT_BOOTSTRAP_EMAIL:-}" ] && [ -n "${CYBERFORT_BOOTSTRAP_PASSWORD:-}" ]; then
  python -m app.cli create-owner --if-empty --org "${CYBERFORT_BOOTSTRAP_ORG:-CYBERFORT}" \
    --email "$CYBERFORT_BOOTSTRAP_EMAIL" --password-env CYBERFORT_BOOTSTRAP_PASSWORD
fi
if [ -n "${CYBERFORT_CONSUMER_ORG_SLUG:-}" ]; then
  python -m app.cli ensure-consumer-org
fi
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --proxy-headers \
  --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-127.0.0.1}" --workers "${WEB_CONCURRENCY:-4}"

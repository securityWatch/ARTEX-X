#!/usr/bin/env bash
# Runs the Fastify API and the Next.js web server in one container.
# The web server proxies /api/* to the API (see apps/web/next.config.mjs), so a
# single exposed port (3000 -> host 8799) serves both UI and API same-origin.
set -euo pipefail

export NODE_ENV=production

# Worker isolation at the filesystem boundary: the API runs as root and keeps
# access to keys/traffic/other tasks, while worker shell commands run as uid
# 10001. Only the active task directory is chowned to the worker at execution.
chmod 711 /app/data /app/data/tasks 2>/dev/null || true
chmod 700 /app/keys /app/skills /app/data/traffic /app/data/evidence /app/data/archives 2>/dev/null || true
find /app/data/tasks -mindepth 1 -maxdepth 1 -type d -exec chmod 700 {} + 2>/dev/null || true

node /app/apps/api/dist/index.js &
API_PID=$!

cd /app/apps/web
PORT="${PORT:-3000}" node_modules/.bin/next start -p "${PORT:-3000}" &
WEB_PID=$!

cleanup() {
  kill "$API_PID" "$WEB_PID" 2>/dev/null || true
}
trap cleanup TERM INT

# Exit as soon as either process dies so the orchestrator can restart the pod.
wait -n "$API_PID" "$WEB_PID" || true
cleanup
exit 1

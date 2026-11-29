#!/usr/bin/env bash
# End-to-end browser test: starts a throw-away server on a temporary database, drives it with Playwright, then stops it.
# Needs: python3 with the backend requirements, node, and `npm i -g playwright && npx playwright install chromium`.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-8791}"
TMP="$(mktemp -d)"
export MIRSA_DB="$TMP/e2e.db" MIRSA_SECRET="e2e-secret-key-that-is-long-enough-for-hs256-signing" MIRSA_ADMIN_PASSWORD="admin-password-123" MIRSA_SEED=0 MIRSA_JOBS=0 MIRSA_ALLOW_PRIVATE_WEBHOOKS=1
cd "$HERE/../backend"
python3 - <<'PY'
from app.db import init_db, session
from app import security
from app.main import create_first_admin
init_db(); create_first_admin()
with session() as c:
    c.execute("INSERT OR IGNORE INTO users (username, password_hash, role, created) VALUES (?,?,?,datetime('now'))", ("boss", security.hash_password("owner-password-123"), "owner"))
PY
python3 -m uvicorn app.main:app --port "$PORT" --log-level warning &
PID=$!
trap 'kill $PID 2>/dev/null || true; rm -rf "$TMP"' EXIT
for i in $(seq 1 40); do curl -sf "http://localhost:$PORT/api/v1/health" >/dev/null && break; sleep 0.5; done
cd "$HERE"
NODE_PATH="$(npm root -g)" BASE="http://localhost:$PORT" OUT="${OUT:-$HERE/screens}" node e2e.js

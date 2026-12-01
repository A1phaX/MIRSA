#!/usr/bin/env bash
# One command for the whole attack lab (macOS / Linux). Run from anywhere:   bash lab/run_lab.sh
# It starts MIRSA (if it is not already running), the fake Acme Lab company, registers Acme Lab as a client,
# starts the agent that watches its logs, runs the attack drill, and then waits so you can look at the dashboard.
# Press Ctrl+C when you are done: everything it started is stopped.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
URL="http://localhost:8000"
LOGS="$ROOT/lab/acme/logs"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; echo; echo "Lab stopped."; }
trap cleanup EXIT INT TERM

# 1. python environment with the packages
if [ ! -x backend/.venv/bin/python ]; then echo "Creating the Python environment..."; python3 -m venv backend/.venv || exit 1; fi
PY="$ROOT/backend/.venv/bin/python"
"$PY" -m pip install -q -r backend/requirements.txt || { echo "Could not install packages."; exit 1; }

# 2. MIRSA
if curl -sf "$URL/api/v1/health" >/dev/null 2>&1; then
  echo "MIRSA is already running at $URL"
else
  echo "Starting MIRSA at $URL ..."
  (cd backend && MIRSA_SECRET="${MIRSA_SECRET:-local-lab-secret-change-me-0123456789abcdef0123456789}" exec "$PY" -m uvicorn app.main:app --port 8000 --log-level warning) >/tmp/mirsa-lab-server.log 2>&1 &
  PIDS+=($!)
  for i in $(seq 1 40); do curl -sf "$URL/api/v1/health" >/dev/null 2>&1 && break; sleep 0.5; done
  curl -sf "$URL/api/v1/health" >/dev/null 2>&1 || { echo "MIRSA did not start. See /tmp/mirsa-lab-server.log"; exit 1; }
fi

# 3. Acme Lab (the fake company)
mkdir -p "$LOGS"; : > "$LOGS/blocklist.txt"
(cd lab/acme && ACME_LOGS="$LOGS" exec "$PY" -m uvicorn app:app --port 9100 --log-level warning) >/tmp/mirsa-lab-acme.log 2>&1 &
PIDS+=($!)
for i in $(seq 1 30); do curl -sf http://127.0.0.1:9100/health >/dev/null 2>&1 && break; sleep 0.5; done
curl -sf http://127.0.0.1:9100/health >/dev/null 2>&1 || { echo "Acme Lab did not start. See /tmp/mirsa-lab-acme.log"; exit 1; }
echo "Acme Lab is running at http://127.0.0.1:9100"

# 4. sign in once (never stored) and register Acme Lab
if [ -z "${MIRSA_USER:-}" ]; then read -r -p "MIRSA owner username: " MIRSA_USER; fi
if [ -z "${MIRSA_PASSWORD:-}" ]; then read -r -s -p "MIRSA owner password: " MIRSA_PASSWORD; echo; fi
export MIRSA_USER MIRSA_PASSWORD
OUT="$("$PY" lab/lab.py setup --url "$URL" 2>&1)"; echo "$OUT" | grep -v "Agent key"
KEY="$(echo "$OUT" | grep -o 'mirsa_[A-Za-z0-9_-]*' | head -1)"
[ -n "$KEY" ] || { echo "Could not get an agent key. Check the username and password above."; exit 1; }

# 5. the agent that watches Acme Lab and enforces approved blocks (app-only: no firewall, no root)
"$PY" backend/agent/mirsa_agent.py --url "$URL" --key "$KEY" --log "$LOGS/access.log" --follow --from-start \
  --asset-name acme-web --app-only --block-file "$LOGS/blocklist.txt" --state "$LOGS/agent-state.json" >/tmp/mirsa-lab-agent.log 2>&1 &
PIDS+=($!)
sleep 2

# 6. the attack
echo; echo "Running the attack drill against Acme Lab..."
"$PY" lab/lab.py drill --url "$URL" --delay 0.2 || exit 1
echo
echo "Done. Open $URL , sign in, switch to Real, and click 'Attack drills' (give it about 10 seconds)."
echo "To see a real block: Threat intelligence -> Block on 203.0.113.60. After ~30 seconds run:"
echo "    curl -H 'X-Lab-Source: 203.0.113.60' http://127.0.0.1:9100/     (should say: Blocked by MIRSA)"
echo "Press Ctrl+C here to stop everything."
while true; do sleep 3600; done

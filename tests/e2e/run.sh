#!/usr/bin/env bash
# Run a dashboard end-to-end test against an isolated backend (never live data).
# Usage: bash tests/e2e/run.sh tests/e2e/assets.e2e.mjs [screenshot.png]
#        bash tests/e2e/run.sh          (demo mode: start both, print test tokens, Ctrl+C to stop)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SPEC=${1:-}; SHOT=${2:-}
PY=${PYTHON:-$ROOT/backend/.venv/bin/python}; [ -x "$PY" ] || PY=python3
API_PORT=${E2E_API_PORT:-8765}; UI_PORT=${E2E_UI_PORT:-5179}
WORK=$(mktemp -d); TOKENS=$WORK/tokens.json
cleanup() { kill ${API_PID:-} ${UI_PID:-} ${LLM_PID:-} 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
if [ -n "$SPEC" ]; then  # automated tests use the stand-in model; demo mode uses a real local Ollama
  "$PY" "$ROOT/tests/e2e/fake_llm.py" 11499 >"$WORK/llm.log" 2>&1 & LLM_PID=$!
  export E2E_LLM_URL="http://127.0.0.1:11499/v1"
fi
SENTINEL_E2E=1 "$PY" "$ROOT/tests/e2e/e2e_server.py" --port "$API_PORT" --tokens "$TOKENS" >"$WORK/api.log" 2>&1 & API_PID=$!
(cd "$ROOT/frontend" && SENTINEL_API_PROXY="http://127.0.0.1:$API_PORT" npx vite --host 127.0.0.1 --port "$UI_PORT" --strictPort >"$WORK/ui.log" 2>&1) & UI_PID=$!
for _ in $(seq 60); do
  curl -sf "http://127.0.0.1:$API_PORT/health/ready" >/dev/null && curl -sf "http://127.0.0.1:$UI_PORT/" >/dev/null && [ -s "$TOKENS" ] && break
  sleep 0.5
done
curl -sf "http://127.0.0.1:$API_PORT/health/ready" >/dev/null || { echo "API did not start:"; tail -20 "$WORK/api.log"; exit 1; }
curl -sf "http://127.0.0.1:$UI_PORT/" >/dev/null || { echo "Dashboard (Vite) did not start:"; tail -20 "$WORK/ui.log"; echo "Tip: run 'cd frontend && npm ci' once, then try again."; exit 1; }
if [ -z "$SPEC" ]; then
  echo "SENTINEL AI demo (isolated test database, test users; nothing touches live data)"
  echo "Open: http://127.0.0.1:$UI_PORT   Tenant ID: tenant_default"
  "$PY" -c "import json,sys;[print(f'{u:13} token: {t}') for u,t in json.load(open(sys.argv[1])).items()]" "$TOKENS"
  if command -v journalctl >/dev/null 2>&1; then
    KEY=$("$PY" -c "import json,sys;print(json.load(open(sys.argv[1]))['key_id'])" "$WORK/collector.json")
    "$PY" "$ROOT/tools/collector/ssh_collector.py" --api "http://127.0.0.1:$API_PORT" --tenant tenant_default \
      --key-id "$KEY" --private-key-file "$WORK/collector.pem" --state-file "$WORK/collector-state.json" \
      --since=-7d >"$WORK/collector.log" 2>&1 || true
    echo "Loaded this machine's real SSH login events (last 7 days): $(tail -1 "$WORK/collector.log")"
  fi
  echo "Press Ctrl+C to stop."
  wait
fi
E2E_PYTHON="$PY" E2E_API="http://127.0.0.1:$API_PORT" E2E_ROOT="$ROOT" node "$ROOT/$SPEC" "http://127.0.0.1:$UI_PORT" "$TOKENS" $SHOT

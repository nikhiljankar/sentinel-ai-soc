#!/usr/bin/env bash
# OWASP ZAP scan of SENTINEL AI (security gate G2.2). Scans an ISOLATED copy of the API
# (tests/e2e/e2e_server.py: temporary SQLite database, test-only tokens) - never live data.
# Active attacks (SQL injection, XSS, path traversal, ...) + passive checks (headers, leaks)
# against every documented endpoint, signed in as an admin with the real tenant filled in.
# Exit 0 = PASS (no High/Medium findings). Report: ~/sentinel-ai/backups/../zap-report-<time>.json
#
#   bash tools/ops/zap_scan.sh                 # uses podman image ghcr.io/zaproxy/zaproxy:stable
#   ZAP_LOCAL=/path/to/zap.sh bash tools/ops/zap_scan.sh   # use a local ZAP install instead
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-$REPO/backend/.venv/bin/python}"; [ -x "$PY" ] || PY=python3
PORT="${ZAP_TARGET_PORT:-8767}"
MINUTES="${ZAP_MINUTES:-20}"
WORK="$(mktemp -d)"; chmod 700 "$WORK"
cleanup() { [ -n "${API_PID:-}" ] && kill "$API_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

echo "== 1. Isolated API on 127.0.0.1:$PORT (temporary database)"
SENTINEL_E2E=1 "$PY" "$REPO/tests/e2e/e2e_server.py" --port "$PORT" --tokens "$WORK/tokens.json" >"$WORK/api.log" 2>&1 &
API_PID=$!
for _ in $(seq 1 40); do curl -sf "http://127.0.0.1:$PORT/health/ready" >/dev/null && [ -s "$WORK/tokens.json" ] && break; sleep 1; done
curl -sf "http://127.0.0.1:$PORT/health/ready" >/dev/null || { echo "FAILED: isolated API did not start"; tail -20 "$WORK/api.log"; exit 1; }

echo "== 2. API description (exported offline; the server does not publish it)"
"$PY" "$REPO/tools/ops/export_openapi.py" --out "$WORK/openapi.json" --fill tenant_id=tenant_default
TOKEN="$("$PY" -c "import json,sys;print(json.load(open(sys.argv[1]))['user_admin'])" "$WORK/tokens.json")"

if [ -n "${ZAP_LOCAL:-}" ]; then IN="$WORK"; else IN="/zap/wrk"; fi
cat > "$WORK/plan.yaml" <<PLAN
env:
  contexts:
    - name: sentinel
      urls: ["http://127.0.0.1:$PORT"]
      includePaths: ["http://127.0.0.1:$PORT.*"]
  parameters: {failOnError: false, progressToStdout: false}
jobs:
  - type: replacer
    rules:
      - {description: auth, matchType: req_header, matchString: Authorization, replacementString: "Bearer $TOKEN"}
      - {description: tenant, matchType: req_header, matchString: X-Tenant-ID, replacementString: tenant_default}
  - type: openapi
    parameters: {apiFile: "$IN/openapi.json", targetUrl: "http://127.0.0.1:$PORT"}
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan
    parameters: {context: sentinel, maxScanDurationInMins: $MINUTES, threadPerHost: 4}
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: report
    parameters: {template: traditional-json, reportDir: "$IN", reportFile: zap-report.json}
PLAN
chmod 600 "$WORK/plan.yaml"; chmod 755 "$WORK"; chmod 644 "$WORK/openapi.json"

echo "== 3. ZAP scan (up to $MINUTES minutes of active attacks)"
if [ -n "${ZAP_LOCAL:-}" ]; then
  NO_PROXY='*' "$ZAP_LOCAL" -cmd -silent -dir "$WORK/home" -autorun "$WORK/plan.yaml" >"$WORK/zap.log" 2>&1 || true
else
  chmod 777 "$WORK"
  podman run --rm --network host --userns keep-id -v "$WORK:/zap/wrk:Z" ghcr.io/zaproxy/zaproxy:stable \
    zap.sh -cmd -silent -autorun /zap/wrk/plan.yaml >"$WORK/zap.log" 2>&1 || true
fi
[ -s "$WORK/zap-report.json" ] || { echo "FAILED: ZAP produced no report"; tail -20 "$WORK/zap.log"; exit 1; }
OUT="$REPO/zap-report-$(date -u +%Y%m%dT%H%M%SZ).json"; cp "$WORK/zap-report.json" "$OUT"

echo "== 4. Results"
"$PY" - "$OUT" "$WORK/api.log" <<'PYEOF'
import json, sys
report = json.load(open(sys.argv[1]))
counts = {"3": 0, "2": 0, "1": 0, "0": 0}
for site in report["site"]:
    for alert in sorted(site["alerts"], key=lambda a: -int(a["riskcode"])):
        counts[alert["riskcode"]] += 1
        first = alert["instances"][0]
        print(f'  {alert["riskdesc"][:22]:22} {alert["alert"][:60]:60} x{len(alert["instances"])}  e.g. {first["method"]} {first["uri"][-55:]}')
crashes = open(sys.argv[2]).read().count("Exception in ASGI application")
print(f"  High={counts['3']} Medium={counts['2']} Low={counts['1']} Info={counts['0']}  server crashes={crashes}")
print(f"  report: {sys.argv[1]}")
if crashes:
    import shutil
    kept = sys.argv[1].replace(".json", "-server.log")
    shutil.copy(sys.argv[2], kept)
    print(f"  server log with the crash details kept: {kept}")
sys.exit(0 if counts["3"] == 0 and counts["2"] == 0 and crashes == 0 else 1)
PYEOF
echo "PASS: no High or Medium findings, no server crashes."

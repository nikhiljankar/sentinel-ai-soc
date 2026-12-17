#!/usr/bin/env bash
# Run the Keycloak collector as a continuous user service (W2.3).
# WHAT: writes ~/.config/systemd/user/sentinel-keycloak-collector.service, enables and starts it.
# NEEDS: tools/ops/keycloak_events_setup.py done (secret file) and a collector key registered with
#        backend/events/workloads.py create --source-id keycloak ... (key file below, mode 600).
# SAFETY: --dry-run prints the unit and changes nothing. Undo:
#         systemctl --user disable --now sentinel-keycloak-collector; rm the unit; daemon-reload.
# Usage: bash tools/ops/install_keycloak_collector.sh [--dry-run] --key-id wlk_<32 hex>
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
UNIT="$HOME/.config/systemd/user/sentinel-keycloak-collector.service"
KEY_FILE="$HOME/.config/sentinel-ai/keycloak-collector.key"
SECRET="$HOME/.config/sentinel-ai/keycloak-events.secret"
DRY=0; KEY_ID=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --key-id) KEY_ID="${2:-}"; shift ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
  shift
done
[[ "$KEY_ID" =~ ^wlk_[0-9a-f]{32}$ ]] || { echo "FAILED: --key-id must be wlk_ + 32 hex"; exit 1; }
for f in "$KEY_FILE" "$SECRET"; do
  [ -f "$f" ] || { echo "FAILED: $f not found"; exit 1; }
  [ "$(stat -c %a "$f")" = 600 ] || { echo "FAILED: $f must be mode 600"; exit 1; }
done
CONTENT="[Unit]
Description=SENTINEL AI Keycloak identity-event collector
Wants=sentinel-ai.service container-sentinel-keycloak.service
After=sentinel-ai.service container-sentinel-keycloak.service
[Service]
ExecStart=$REPO/backend/.venv/bin/python $REPO/tools/collector/keycloak_collector.py --tenant tenant_default --key-id $KEY_ID --private-key-file %h/.config/sentinel-ai/keycloak-collector.key --follow
Restart=always
RestartSec=30
[Install]
WantedBy=default.target"
if [ "$DRY" = 1 ]; then echo "DRY-RUN: would write $UNIT:"; printf '%s\n' "$CONTENT" | sed 's/^/    | /'; echo "DRY RUN complete. Nothing was changed."; exit 0; fi
mkdir -p "$(dirname "$UNIT")"
printf '%s\n' "$CONTENT" > "$UNIT"
systemctl --user daemon-reload
systemctl --user enable --now sentinel-keycloak-collector.service
sleep 20
echo "sentinel-keycloak-collector: $(systemctl --user is-active sentinel-keycloak-collector.service)"
journalctl --user -u sentinel-keycloak-collector.service -n 8 --no-pager -o cat

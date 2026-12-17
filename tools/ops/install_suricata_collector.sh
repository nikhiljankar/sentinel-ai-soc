#!/usr/bin/env bash
# Run the Suricata network-sensor collector as a continuous user service (Network Security).
# WHAT: writes ~/.config/systemd/user/sentinel-suricata-collector.service, enables and starts it.
# NEEDS: sudo bash tools/ops/suricata_setup.sh <this-machine-ip> done, and a collector key registered with
#        backend/events/workloads.py create --source-id network-suricata ... (key file below, mode 600).
# The first start skips the existing sensor history (--start-at-end); a cursor file keeps the place after that.
# SAFETY: --dry-run prints the unit and changes nothing. Undo:
#         systemctl --user disable --now sentinel-suricata-collector; rm the unit; daemon-reload.
# Usage: bash tools/ops/install_suricata_collector.sh [--dry-run] --key-id wlk_<32 hex> --ignore <ingest-ip>:<port>
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
UNIT="$HOME/.config/systemd/user/sentinel-suricata-collector.service"
KEY_FILE="$HOME/.config/sentinel-ai/suricata-collector.key"
DRY=0; KEY_ID=""; IGNORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --key-id) KEY_ID="${2:-}"; shift ;;
    --ignore) IGNORE="${2:-}"; shift ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
  shift
done
[[ "$KEY_ID" =~ ^wlk_[0-9a-f]{32}$ ]] || { echo "FAILED: --key-id must be wlk_ + 32 hex"; exit 1; }
[[ "$IGNORE" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5}$ ]] || { echo "FAILED: --ignore must be the ingestion entrance ip:port"; exit 1; }
[ -f "$KEY_FILE" ] || { echo "FAILED: $KEY_FILE not found"; exit 1; }
[ "$(stat -c %a "$KEY_FILE")" = 600 ] || { echo "FAILED: $KEY_FILE must be mode 600"; exit 1; }
head -c 1 /var/log/suricata/eve.json >/dev/null 2>&1 || { echo "FAILED: cannot read /var/log/suricata/eve.json (run sudo bash tools/ops/suricata_setup.sh)"; exit 1; }
CONTENT="[Unit]
Description=SENTINEL AI network sensor collector (Suricata EVE)
Wants=sentinel-ai.service
After=sentinel-ai.service
[Service]
ExecStart=$REPO/backend/.venv/bin/python $REPO/tools/collector/suricata_collector.py --tenant tenant_default --key-id $KEY_ID --private-key-file %h/.config/sentinel-ai/suricata-collector.key --ignore $IGNORE --start-at-end --follow
Restart=always
RestartSec=30
[Install]
WantedBy=default.target"
if [ "$DRY" = 1 ]; then echo "DRY-RUN: would write $UNIT:"; printf '%s\n' "$CONTENT" | sed 's/^/    | /'; echo "DRY RUN complete. Nothing was changed."; exit 0; fi
mkdir -p "$(dirname "$UNIT")"
printf '%s\n' "$CONTENT" > "$UNIT"
systemctl --user daemon-reload
systemctl --user enable --now sentinel-suricata-collector.service
sleep 10
echo "sentinel-suricata-collector: $(systemctl --user is-active sentinel-suricata-collector.service)"
journalctl --user -u sentinel-suricata-collector.service -n 8 --no-pager -o cat

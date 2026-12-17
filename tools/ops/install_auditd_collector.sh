#!/usr/bin/env bash
# Run the auditd collector as a continuous user service (H3.1).
# WHAT: writes ~/.config/systemd/user/sentinel-auditd-collector.service, enables and starts it.
# NEEDS: sudo bash tools/ops/auditd_setup.sh done, and a collector key registered with
#        backend/events/workloads.py create --source-id linux-auditd ... (key file below, mode 600).
# The first start skips the existing audit history (--start-at-end); a cursor file keeps the place after that.
# SAFETY: --dry-run prints the unit and changes nothing. Undo:
#         systemctl --user disable --now sentinel-auditd-collector; rm the unit; daemon-reload.
# Usage: bash tools/ops/install_auditd_collector.sh [--dry-run] --key-id wlk_<32 hex>
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
UNIT="$HOME/.config/systemd/user/sentinel-auditd-collector.service"
KEY_FILE="$HOME/.config/sentinel-ai/auditd-collector.key"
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
[ -f "$KEY_FILE" ] || { echo "FAILED: $KEY_FILE not found"; exit 1; }
[ "$(stat -c %a "$KEY_FILE")" = 600 ] || { echo "FAILED: $KEY_FILE must be mode 600"; exit 1; }
head -c 1 /var/log/audit/audit.log >/dev/null 2>&1 || { echo "FAILED: cannot read /var/log/audit/audit.log (run sudo bash tools/ops/auditd_setup.sh)"; exit 1; }
CONTENT="[Unit]
Description=SENTINEL AI Linux auditd endpoint collector
Wants=sentinel-ai.service
After=sentinel-ai.service
[Service]
ExecStart=$REPO/backend/.venv/bin/python $REPO/tools/collector/auditd_collector.py --tenant tenant_default --key-id $KEY_ID --private-key-file %h/.config/sentinel-ai/auditd-collector.key --start-at-end --follow
Restart=always
RestartSec=30
[Install]
WantedBy=default.target"
if [ "$DRY" = 1 ]; then echo "DRY-RUN: would write $UNIT:"; printf '%s\n' "$CONTENT" | sed 's/^/    | /'; echo "DRY RUN complete. Nothing was changed."; exit 0; fi
mkdir -p "$(dirname "$UNIT")"
printf '%s\n' "$CONTENT" > "$UNIT"
systemctl --user daemon-reload
systemctl --user enable --now sentinel-auditd-collector.service
sleep 10
echo "sentinel-auditd-collector: $(systemctl --user is-active sentinel-auditd-collector.service)"
journalctl --user -u sentinel-auditd-collector.service -n 8 --no-pager -o cat

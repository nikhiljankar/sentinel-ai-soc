#!/usr/bin/env bash
# Daily threat-intel feed + CISA KEV sync as a user systemd timer (H5).
# WHAT: writes ~/.config/systemd/user/sentinel-feed-sync.{service,timer}; runs tools/ops/feed_sync.py daily at
#       about 05:23 (randomised by up to 30 minutes; catches up after the machine was off); starts one run now.
# NEEDS: an admin user id with threat_intel:manage and vulnerabilities:manage (the same --as-user as other operator tools).
# SAFETY: --dry-run prints the units and changes nothing. Undo:
#         systemctl --user disable --now sentinel-feed-sync.timer; rm the two units; daemon-reload.
# Usage: bash tools/ops/install_feed_sync.sh [--dry-run] --as-user <user id>
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
UNITS="$HOME/.config/systemd/user"
DRY=0; AS_USER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --as-user) AS_USER="${2:-}"; shift ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
  shift
done
[[ "$AS_USER" =~ ^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$ ]] || { echo "FAILED: --as-user must be a user id"; exit 1; }
SERVICE="[Unit]
Description=SENTINEL AI threat-intel feeds and CISA KEV sync
Wants=sentinel-ai.service
After=sentinel-ai.service network-online.target
[Service]
Type=oneshot
WorkingDirectory=$REPO
ExecStart=$REPO/backend/.venv/bin/python $REPO/tools/ops/feed_sync.py --env-file $REPO/.env --tenant tenant_default --as-user $AS_USER"
TIMER="[Unit]
Description=Daily SENTINEL AI feed sync
[Timer]
OnCalendar=*-*-* 05:23:00
RandomizedDelaySec=30m
Persistent=true
[Install]
WantedBy=timers.target"
if [ "$DRY" = 1 ]; then printf 'DRY-RUN service:\n%s\n\nDRY-RUN timer:\n%s\nDRY RUN complete. Nothing was changed.\n' "$SERVICE" "$TIMER"; exit 0; fi
mkdir -p "$UNITS"
printf '%s\n' "$SERVICE" > "$UNITS/sentinel-feed-sync.service"
printf '%s\n' "$TIMER" > "$UNITS/sentinel-feed-sync.timer"
systemctl --user daemon-reload
systemctl --user enable --now sentinel-feed-sync.timer
systemctl --user start sentinel-feed-sync.service || true
echo "sentinel-feed-sync.timer: $(systemctl --user is-active sentinel-feed-sync.timer)"
journalctl --user -u sentinel-feed-sync.service -n 6 --no-pager -o cat

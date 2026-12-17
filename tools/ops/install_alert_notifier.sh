#!/usr/bin/env bash
# Alert and collector-health notifications as a continuous user service (H5).
# WHAT: writes ~/.config/systemd/user/sentinel-notifier.service (tools/ops/alert_notifier.py --follow), sends one
#       test message first, then enables and starts the service.
# NEEDS: a settings file (mode 600) - start from: bash tools/ops/install_alert_notifier.sh --template > ~/.config/sentinel-ai/notify.env
#        then edit it and chmod 600. Secrets (webhook URL, SMTP password file) stay in that file and are never printed.
# SAFETY: --dry-run prints the unit and changes nothing. Undo:
#         systemctl --user disable --now sentinel-notifier; rm the unit; daemon-reload.
# Usage: bash tools/ops/install_alert_notifier.sh [--dry-run] --as-user <user id> [--settings <file>]
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
UNIT="$HOME/.config/systemd/user/sentinel-notifier.service"
SETTINGS="$HOME/.config/sentinel-ai/notify.env"
DRY=0; AS_USER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --as-user) AS_USER="${2:-}"; shift ;;
    --settings) SETTINGS="${2:-}"; shift ;;
    --template) cat <<'TEMPLATE'
# SENTINEL AI notifications. Keep this file private: chmod 600. Configure a webhook and/or e-mail.
# Slack: Apps -> Incoming Webhooks. Microsoft Teams: channel -> Workflows "Post to a channel when a webhook request is received".
NOTIFY_WEBHOOK_URL=
NOTIFY_WEBHOOK_KIND=slack
# E-mail (STARTTLS is required unless the server is this machine). Put the password alone in a mode-600 file.
NOTIFY_SMTP_HOST=
NOTIFY_SMTP_PORT=587
NOTIFY_SMTP_USER=
NOTIFY_SMTP_PASSWORD_FILE=
NOTIFY_EMAIL_FROM=
NOTIFY_EMAIL_TO=
# Which alerts: info, low, medium, high or critical (and above). Collector silent after N minutes.
NOTIFY_MIN_SEVERITY=high
NOTIFY_SILENT_MINUTES=30
NOTIFY_DASHBOARD_URL=https://sentinel.test
TEMPLATE
      exit 0 ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
  shift
done
[[ "$AS_USER" =~ ^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$ ]] || { echo "FAILED: --as-user must be a user id"; exit 1; }
[ -f "$SETTINGS" ] || { echo "FAILED: $SETTINGS not found (create it with --template)"; exit 1; }
[ "$(stat -c %a "$SETTINGS")" = 600 ] || { echo "FAILED: $SETTINGS must be mode 600"; exit 1; }
CMD="$REPO/backend/.venv/bin/python $REPO/tools/ops/alert_notifier.py --env-file $REPO/.env --settings $SETTINGS --tenant tenant_default --as-user $AS_USER"
CONTENT="[Unit]
Description=SENTINEL AI alert and collector-health notifications
Wants=sentinel-ai.service
After=sentinel-ai.service network-online.target
[Service]
WorkingDirectory=$REPO
ExecStart=$CMD --follow
Restart=always
RestartSec=30
[Install]
WantedBy=default.target"
if [ "$DRY" = 1 ]; then echo "DRY-RUN: would write $UNIT:"; printf '%s\n' "$CONTENT" | sed 's/^/    | /'; echo "DRY RUN complete. Nothing was changed."; exit 0; fi
(cd "$REPO" && $CMD --test) || { echo "FAILED: the test message could not be sent (see above)"; exit 1; }
mkdir -p "$(dirname "$UNIT")"
printf '%s\n' "$CONTENT" > "$UNIT"
systemctl --user daemon-reload
systemctl --user enable --now sentinel-notifier.service
sleep 5
echo "sentinel-notifier: $(systemctl --user is-active sentinel-notifier.service)"
journalctl --user -u sentinel-notifier.service -n 5 --no-pager -o cat

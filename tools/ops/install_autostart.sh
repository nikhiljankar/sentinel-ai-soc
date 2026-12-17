#!/usr/bin/env bash
# SENTINEL AI - auto-start after reboot (M7a). User-level only: no sudo, no system files.
#
# WHAT: 1) one systemd user unit per required container (starts the EXISTING container; never
#          recreates it or touches its data), 2) the API waits for those containers,
#       3) the SSH collector runs continuously as a user service and resumes from its cursor.
# WHY:  after the VM restarted on 2026-12-12, search and the event bus stayed stopped and the
#       API reported "Search unavailable"; the collector also had to be run by hand.
# SAFETY: --dry-run prints every action and changes nothing. Re-running is safe (idempotent).
#        Undo: systemctl --user disable --now container-<name> sentinel-ssh-collector;
#              rm the listed unit files; systemctl --user daemon-reload.
#
# Usage (from ~/sentinel-ai):
#   bash tools/ops/install_autostart.sh --dry-run
#   bash tools/ops/install_autostart.sh --collector-key-id wlk_<32 hex>
set -euo pipefail
USER="${USER:-$(id -un)}"

CONTAINERS=(sentinel-batch9-postgres sentinel-secure-opensearch sentinel-secure-redpanda)
UNIT_DIR="$HOME/.config/systemd/user"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
DRY=0; KEY_ID=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --collector-key-id) KEY_ID="${2:-}"; shift ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
  shift
done
run() { if [ "$DRY" = 1 ]; then echo "DRY-RUN: $*"; else eval "$@"; fi; }
write() {  # write <path> <content>
  if [ "$DRY" = 1 ]; then echo "DRY-RUN: write $1:"; printf '%s\n' "$2" | sed 's/^/    | /'; else printf '%s\n' "$2" > "$1"; fi
}

echo "== Preflight"
command -v podman >/dev/null || { echo "FAILED: podman not found"; exit 1; }
for c in "${CONTAINERS[@]}"; do
  podman container exists "$c" || { echo "FAILED: container $c does not exist"; exit 1; }
  echo "container $c: $(podman inspect -f '{{.State.Status}}' "$c")"
done
echo "linger (start without login): $(loginctl show-user "$USER" -p Linger --value 2>/dev/null || echo unknown)"
systemctl --user cat sentinel-ai >/dev/null 2>&1 || { echo "FAILED: sentinel-ai user service not found"; exit 1; }
if [ -n "$KEY_ID" ] && ! [[ "$KEY_ID" =~ ^wlk_[0-9a-f]{32}$ ]]; then echo "FAILED: --collector-key-id must be wlk_ + 32 hex"; exit 1; fi
[ -f "$HOME/.config/sentinel-ai/ssh-collector.key" ] || echo "note: collector key file missing; collector service will be skipped"
run mkdir -p "$UNIT_DIR" "$UNIT_DIR/sentinel-ai.service.d"

echo "== 1. Container units (start existing containers; data untouched)"
WANTS=""
for c in "${CONTAINERS[@]}"; do
  unit="container-$c.service"; WANTS="$WANTS $unit"
  write "$UNIT_DIR/$unit" "[Unit]
Description=SENTINEL AI container $c
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/env podman start $c
ExecStop=/usr/bin/env podman stop -t 30 $c
TimeoutStartSec=180
[Install]
WantedBy=default.target"
done

echo "== 2. API waits for the containers"
write "$UNIT_DIR/sentinel-ai.service.d/10-after-containers.conf" "[Unit]
Wants=$WANTS
After=$WANTS"

echo "== 3. SSH collector as a continuous service"
if [ -n "$KEY_ID" ] && [ -f "$HOME/.config/sentinel-ai/ssh-collector.key" ]; then
  write "$UNIT_DIR/sentinel-ssh-collector.service" "[Unit]
Description=SENTINEL AI SSH login collector (follows the journal)
Wants=sentinel-ai.service
After=sentinel-ai.service
[Service]
ExecStart=$REPO/backend/.venv/bin/python $REPO/tools/collector/ssh_collector.py --tenant tenant_default --key-id $KEY_ID --private-key-file %h/.config/sentinel-ai/ssh-collector.key --follow
Restart=always
RestartSec=15
[Install]
WantedBy=default.target"
  COLLECTOR=sentinel-ssh-collector.service
else
  echo "skipped (pass --collector-key-id and make sure the key file exists)"; COLLECTOR=""
fi

echo "== 4. Enable"
run systemctl --user daemon-reload
for unit in $WANTS $COLLECTOR; do run systemctl --user enable --now "$unit"; done
run systemctl --user restart sentinel-ai

if [ "$DRY" = 1 ]; then echo; echo "DRY RUN complete. Nothing was changed."; exit 0; fi
echo "== 5. Verify"
sleep 40
for unit in $WANTS sentinel-ai.service $COLLECTOR; do echo "$unit: $(systemctl --user is-active "$unit")"; done
echo "readiness: $(curl -s http://127.0.0.1:8000/health/ready)"
[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" = "yes" ] || echo "WARNING: linger is off; services start only after you log in (enable with: loginctl enable-linger $USER)"
echo "DONE"

#!/usr/bin/env bash
# Root part of the browser sign-in (G2.1). Run once:  sudo bash tools/ops/sso_root_setup.sh
# WHAT: 1) /etc/hosts: 127.0.0.2 sentinel.test   (sentinel-idp.test keeps 127.0.0.1)
#       2) systemd socket on 127.0.0.2:443 that forwards to the dashboard front door on
#          127.0.0.1:18444 (same pattern as the existing Keycloak forwarding on 127.0.0.1:443).
#          Caddy keeps running as your normal user; only the socket is owned by root.
# SAFETY: idempotent; --dry-run prints and changes nothing. Undo:
#   systemctl disable --now sentinel-web-proxy.socket sentinel-web-proxy.service
#   rm /etc/systemd/system/sentinel-web-proxy.{socket,service}; systemctl daemon-reload
#   and remove the "127.0.0.2 sentinel.test" line from /etc/hosts.
set -euo pipefail
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
[ "$(id -u)" = 0 ] || { echo "FAILED: run with sudo"; exit 1; }
PROXYD=""
for c in /usr/lib/systemd/systemd-socket-proxyd /lib/systemd/systemd-socket-proxyd; do [ -x "$c" ] && PROXYD="$c" && break; done
[ -n "$PROXYD" ] || { echo "FAILED: systemd-socket-proxyd not found"; exit 1; }
do_() { if [ "$DRY" = 1 ]; then echo "DRY-RUN: $*"; else eval "$@"; fi; }

echo "== 1. hosts entry"
if grep -qE '^127\.0\.0\.2[[:space:]]+sentinel\.test([[:space:]]|$)' /etc/hosts; then echo "present: no change"
else do_ "cp /etc/hosts /etc/hosts.bak-sentinel-web && printf '127.0.0.2 sentinel.test\n' >> /etc/hosts"; echo "added 127.0.0.2 sentinel.test (backup /etc/hosts.bak-sentinel-web)"; fi

echo "== 2. port 443 on 127.0.0.2 -> 127.0.0.1:18444"
SOCKET='[Unit]
Description=SENTINEL AI dashboard HTTPS (127.0.0.2:443)
[Socket]
ListenStream=127.0.0.2:443
FreeBind=true
[Install]
WantedBy=sockets.target'
SERVICE="[Unit]
Description=SENTINEL AI dashboard HTTPS forwarder
Requires=sentinel-web-proxy.socket
After=sentinel-web-proxy.socket
[Service]
ExecStart=$PROXYD 127.0.0.1:18444
DynamicUser=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes"
if [ "$DRY" = 1 ]; then
  echo "DRY-RUN: write /etc/systemd/system/sentinel-web-proxy.socket and .service, enable the socket"
else
  printf '%s\n' "$SOCKET" > /etc/systemd/system/sentinel-web-proxy.socket
  printf '%s\n' "$SERVICE" > /etc/systemd/system/sentinel-web-proxy.service
  systemctl daemon-reload
  systemctl enable --now sentinel-web-proxy.socket
  sleep 1
  ss -ltn | grep -q '127.0.0.2:443' || { echo "FAILED: nothing listens on 127.0.0.2:443"; exit 1; }
  echo "listening on 127.0.0.2:443"
fi
echo; [ "$DRY" = 1 ] && echo "DRY RUN complete. Nothing was changed." || echo "DONE."

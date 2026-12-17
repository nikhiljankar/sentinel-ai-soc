#!/usr/bin/env bash
# ROOT STEP (run with sudo) - H3.2: let ONE collector machine reach the ingestion entrance.
# WHAT: adds a ufw rule "allow from <collector-ip> to <this machine's listen-ip> port <port>/tcp".
#       Nothing else is opened; every other machine stays blocked by the firewall (and by Caddy).
# SAFETY: idempotent; only adds this one rule. Undo: sudo ufw delete allow from <ip> to <listen-ip> port <port> proto tcp
# Usage: sudo bash tools/ops/ingest_root_setup.sh <collector-ip> <listen-ip> <port>
set -uo pipefail
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run with sudo"
[ $# = 3 ] || fail "usage: sudo bash $0 <collector-ip> <listen-ip> <port>"
IP=$1; LISTEN=$2; PORT=$3
python3 - "$IP" "$LISTEN" "$PORT" <<'PY' || fail "invalid arguments (private IPv4 addresses and a port 1025-65535 expected)"
import ipaddress, sys
a, b = ipaddress.ip_address(sys.argv[1]), ipaddress.ip_address(sys.argv[2])
assert a.version == b.version == 4 and a.is_private and b.is_private and not a.is_loopback and not b.is_loopback
assert 1024 < int(sys.argv[3]) < 65536
PY
ip -4 -o addr show | grep -q " $LISTEN/" || fail "$LISTEN is not an address of this machine"
command -v ufw >/dev/null || fail "ufw not installed"
if ufw status | grep -q "^Status: active"; then
  ufw allow from "$IP" to "$LISTEN" port "$PORT" proto tcp comment 'SENTINEL collector ingestion' >/dev/null || fail "ufw rule not added"
  ufw status | grep -E "^$LISTEN $PORT/tcp +ALLOW +$IP( |$)" >/dev/null || { ufw status; fail "rule not visible in ufw status"; }
  pass "ufw allows $IP -> $LISTEN:$PORT/tcp only"
else
  pass "ufw is not active: no rule needed (Caddy still allows only $IP)"
fi
# marker for the deploy script (it cannot read the firewall without root)
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
  STATE=$(getent passwd "$SUDO_USER" | cut -d: -f6)/.local/state/sentinel-ai
  sudo -u "$SUDO_USER" mkdir -p "$STATE" && sudo -u "$SUDO_USER" touch "$STATE/ingest-firewall-$IP-$LISTEN-$PORT.ok"
fi
echo; echo "INGEST ROOT SETUP PASSED"

#!/usr/bin/env bash
# ROOT STEP (run with sudo) - Network Security: Suricata network sensor on this machine.
# WHAT: installs Suricata + suricata-update, downloads the free Emerging Threats Open rules, runs Suricata as its own
#       service (sentinel-suricata) listening on the network card that has <this-machine-ip>, with HOME_NET = that
#       network; lets the adm group read /var/log/suricata (the collector is a member of adm, not root); updates the
#       rules daily; proves detection with the standard harmless test (testmynids.org -> "id check returned root").
# SAFETY: the Ubuntu suricata.service is disabled (not removed); Suricata only LISTENS (IDS mode, nothing is blocked).
#         Undo: systemctl disable --now sentinel-suricata sentinel-suricata-update.timer;
#               rm /etc/systemd/system/sentinel-suricata*; apt remove suricata suricata-update
# Usage: sudo bash tools/ops/suricata_setup.sh <this-machine-ip>
set -uo pipefail
step() { printf '\n== %s\n' "$1"; }
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run with sudo"
[ $# = 1 ] || fail "usage: sudo bash $0 <this-machine-ip>"
IP=$1
TARGET_USER="${SUDO_USER:-}"
[ -n "$TARGET_USER" ] && [ "$TARGET_USER" != root ] || fail "run with sudo from your normal account"
LINE=$(ip -4 -o addr show | awk -v ip="$IP" '{split($4, a, "/"); if (a[1] == ip) print $2, $4}')
[ -n "$LINE" ] || fail "$IP is not an address of this machine"
IFACE=${LINE%% *}; CIDR=${LINE##* }
HOME_NET=$(python3 -c "import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)" "$CIDR")

step "1/7 install Suricata"
for i in 1 2 3; do DEBIAN_FRONTEND=noninteractive apt-get install -y -q suricata suricata-update acl >/dev/null && break; sleep 5; done
command -v suricata >/dev/null && command -v suricata-update >/dev/null || fail "suricata / suricata-update not installed"
systemctl disable --now suricata.service >/dev/null 2>&1 || true
pass "$(suricata -V 2>&1 | head -1); Ubuntu's own suricata.service disabled (we run sentinel-suricata)"

step "2/7 Emerging Threats Open rules"
suricata-update --no-test >/tmp/sentinel-suricata-update.log 2>&1 || { tail -5 /tmp/sentinel-suricata-update.log; fail "suricata-update failed (internet needed)"; }
N=$(grep -c '^alert' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo 0)
[ "$N" -gt 10000 ] && pass "$N rules in /var/lib/suricata/rules/suricata.rules" || fail "only $N rules loaded"

step "3/7 configuration test (interface $IFACE, HOME_NET $HOME_NET)"
ARGS="-c /etc/suricata/suricata.yaml --af-packet=$IFACE --set vars.address-groups.HOME_NET=[$HOME_NET] --pidfile /run/suricata.pid"
T=$(suricata -T $ARGS 2>&1) || { echo "$T" | tail -5; fail "suricata -T failed"; }
pass "configuration valid"

step "4/7 service sentinel-suricata"
cat > /etc/systemd/system/sentinel-suricata.service <<EOF
[Unit]
Description=SENTINEL AI network sensor (Suricata IDS on $IFACE, listen only)
After=network-online.target
Wants=network-online.target
[Service]
ExecStartPre=/bin/rm -f /run/suricata.pid
ExecStart=/usr/bin/suricata $ARGS
ExecReload=/bin/kill -USR2 \$MAINPID
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/sentinel-suricata-update.service <<'EOF'
[Unit]
Description=SENTINEL AI: update Suricata rules (Emerging Threats Open) and reload them
[Service]
Type=oneshot
ExecStart=/usr/bin/suricata-update --no-test
ExecStartPost=/bin/systemctl reload sentinel-suricata.service
EOF
cat > /etc/systemd/system/sentinel-suricata-update.timer <<'EOF'
[Unit]
Description=Daily Suricata rule update
[Timer]
OnCalendar=*-*-* 04:17:00
RandomizedDelaySec=30m
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now sentinel-suricata.service sentinel-suricata-update.timer >/dev/null 2>&1
pass "sentinel-suricata enabled; daily rule update timer enabled"

step "5/7 log access for the collector (group adm)"
mkdir -p /var/log/suricata
chgrp adm /var/log/suricata && chmod 2750 /var/log/suricata
setfacl -m g:adm:rx /var/log/suricata && setfacl -d -m g:adm:r /var/log/suricata || fail "setfacl failed"
for i in $(seq 1 30); do [ -s /var/log/suricata/eve.json ] && break; sleep 2; done  # rules load can take a minute
[ -s /var/log/suricata/eve.json ] || { journalctl -u sentinel-suricata -n 15 --no-pager -o cat; fail "eve.json not written"; }
chgrp adm /var/log/suricata/*.json /var/log/suricata/*.log 2>/dev/null; chmod g+r /var/log/suricata/*.json /var/log/suricata/*.log 2>/dev/null
id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx adm || fail "$TARGET_USER is not in group adm"
sudo -u "$TARGET_USER" head -c 1 /var/log/suricata/eve.json >/dev/null 2>&1 && pass "$TARGET_USER can read eve.json" || fail "$TARGET_USER cannot read eve.json"

step "6/7 sensor running and listening"
systemctl is-active --quiet sentinel-suricata && pass "sentinel-suricata active" || fail "sentinel-suricata not active"
P=$(ip -d link show "$IFACE" | grep -o 'promiscuity [0-9]*' | awk '{print $2}')
[ "${P:-0}" -gt 0 ] && pass "$IFACE listening in promiscuous mode (also sees neighbours' traffic where VMware allows it)" \
  || echo "NOTE: $IFACE promiscuous mode not active; Suricata still sees this machine's own traffic"

step "7/7 detection test (standard harmless test request)"
START=$(date -u +%FT%T)
for i in 1 2 3; do curl -s --max-time 10 http://testmynids.org/uid/index.html >/dev/null && break; sleep 3; done
OK=0; for i in $(seq 1 20); do sleep 3; grep -q '"signature_id":2100498' /var/log/suricata/eve.json && { OK=1; break; }; done
[ "$OK" = 1 ] && pass "Suricata alerted: GPL ATTACK_RESPONSE id check returned root (SID 2100498)" \
  || fail "no test alert in eve.json (is testmynids.org reachable? see journalctl -u sentinel-suricata)"
echo; echo "SURICATA SETUP PASSED"

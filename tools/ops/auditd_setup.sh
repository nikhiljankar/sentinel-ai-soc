#!/usr/bin/env bash
# ROOT STEP (run with sudo) - H3.1 Linux endpoint telemetry with auditd.
# WHAT: installs auditd, adds /etc/audit/rules.d/50-sentinel.rules (process starts by real users,
#       identity-file writes, audit-config changes), sets log_group = adm so the collector (a member
#       of adm, not root) can read /var/log/audit/audit.log, loads the rules and verifies them.
# SAFETY: backs up /etc/audit/auditd.conf once (auditd.conf.sentinel-backup); idempotent.
#         Undo: rm /etc/audit/rules.d/50-sentinel.rules; restore the backup; augenrules --load;
#               systemctl restart auditd.
# Usage: sudo bash tools/ops/auditd_setup.sh
set -uo pipefail
step() { printf '\n== %s\n' "$1"; }
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run with sudo"
TARGET_USER="${SUDO_USER:-}"
[ -n "$TARGET_USER" ] && [ "$TARGET_USER" != root ] || fail "run with sudo from your normal account"

step "1/5 install auditd"
if ! command -v auditctl >/dev/null; then
  for i in 1 2 3; do DEBIAN_FRONTEND=noninteractive apt-get install -y auditd && break; sleep 5; done
fi
command -v auditctl >/dev/null && pass "auditd installed ($(auditctl -v 2>&1 | head -1))" || fail "auditd not installed"
if auditctl -s 2>/dev/null | grep -q '^enabled 2'; then fail "audit rules are locked (enabled 2); reboot without -e 2 first"; fi

step "2/5 rules"
cat > /etc/audit/rules.d/50-sentinel.rules <<'RULES'
## SENTINEL AI (H3.1). Process starts by real login users; system daemons are excluded by auid.
-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k sentinel_exec
-a always,exit -F arch=b32 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k sentinel_exec
## Local accounts and sudo rights (persistence, T1136/T1098)
-w /etc/passwd -p wa -k sentinel_identity
-w /etc/shadow -p wa -k sentinel_identity
-w /etc/group -p wa -k sentinel_identity
-w /etc/gshadow -p wa -k sentinel_identity
-w /etc/sudoers -p wa -k sentinel_identity
-w /etc/sudoers.d/ -p wa -k sentinel_identity
## Audit tampering (T1562.012): CONFIG_CHANGE records are logged by the kernel anyway
-w /etc/audit/ -p wa -k sentinel_audit_config
RULES
chmod 640 /etc/audit/rules.d/50-sentinel.rules
pass "/etc/audit/rules.d/50-sentinel.rules written"

step "3/5 log readable by group adm"
CONF=/etc/audit/auditd.conf
[ -f "$CONF.sentinel-backup" ] || cp -p "$CONF" "$CONF.sentinel-backup"
if grep -qE '^\s*log_group\s*=' "$CONF"; then
  sed -i -E 's/^\s*log_group\s*=.*/log_group = adm/' "$CONF"
else
  echo 'log_group = adm' >> "$CONF"
fi
grep -qE '^log_group = adm$' "$CONF" && pass "log_group = adm (backup: $CONF.sentinel-backup)" || fail "log_group not set"
id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx adm && pass "$TARGET_USER is in group adm" \
  || fail "$TARGET_USER is not in group adm (usermod -aG adm $TARGET_USER, then log out and in)"

step "4/5 load rules and restart auditd"
systemctl enable auditd >/dev/null 2>&1
augenrules --load >/dev/null 2>&1 || auditctl -R /etc/audit/audit.rules >/dev/null 2>&1 || fail "augenrules --load failed"
# auditd refuses 'systemctl restart' on some releases; service(8) works everywhere
service auditd restart 2>/dev/null || systemctl restart auditd || fail "auditd restart failed"
sleep 2
{ systemctl is-active --quiet auditd 2>/dev/null || pgrep -x auditd >/dev/null; } && pass "auditd active" || fail "auditd not active"
chgrp adm /var/log/audit /var/log/audit/audit.log && chmod 0750 /var/log/audit && chmod 0640 /var/log/audit/audit.log
N=$(auditctl -l | grep -c 'sentinel_')
[ "$N" -ge 9 ] && pass "$N sentinel audit rules loaded" || fail "only $N sentinel rules loaded: $(auditctl -l | head -5)"

step "5/5 collector can read the log"
if sudo -u "$TARGET_USER" head -c 1 /var/log/audit/audit.log >/dev/null 2>&1; then
  pass "$TARGET_USER can read /var/log/audit/audit.log"
else
  fail "$TARGET_USER cannot read /var/log/audit/audit.log"
fi
echo; echo "AUDITD SETUP PASSED"

"""Attack-story (sequence) detection across collectors, at alert level.

A password-guessing success (alert "successful login after repeated failures") followed within WINDOW seconds by
a post-exploitation alert (suspicious command, encoded PowerShell, account or audit change, antivirus detection ...)
for the same user on the same machine raises ONE critical alert that tells the whole story.

Collectors may read only their own events, but may read the tenant's alerts; every alert records its entities
(machine, user, source IP) in its rationale, so the story can be joined across the SSH, auditd and Windows
collectors without reading other collectors' events.
"""
from __future__ import annotations

import json
from datetime import timedelta

from backend.detections.rules import (AUDIT_CONFIG_CHANGED, CONTENT_RULES, IAM_IDENTITY_FILE_CHANGED, PROC_DOWNLOAD_EXECUTE,
                                      PROC_ENCODED_PAYLOAD, PROC_EXEC_FROM_TEMP, PROC_REVERSE_SHELL, WINDOWS_RULES,
                                      DetectionRule, _validate_rule)
from backend.events.contracts import utc_now, utc_text

WINDOW = 1800
INITIAL_RULES = ("drl_sentinel_auth_success_after_failures",)
FOLLOW_UP_RULES = frozenset(rule.rule_id for rule in (
    PROC_REVERSE_SHELL, PROC_DOWNLOAD_EXECUTE, PROC_EXEC_FROM_TEMP, PROC_ENCODED_PAYLOAD,
    IAM_IDENTITY_FILE_CHANGED, AUDIT_CONFIG_CHANGED) + WINDOWS_RULES
    + tuple(rule for rule in CONTENT_RULES if rule.rule_id != "drl_sentinel_alternate_credentials_logon"))

GUESSED_LOGIN_THEN_ACTIVITY = DetectionRule(
    rule_id="drl_sentinel_seq_guessed_login_then_activity", version=1, enabled=True, alert_severity="critical",
    title="Attack story: password guessed, then suspicious activity",
    description=("A login succeeded after repeated failures (password guessing), and within 30 minutes the same user "
                 "did something suspicious on the same machine (attack command, encoded PowerShell, account change ...)."),
    rationale=("Each step alone can be innocent; together they are the classic intrusion path: guess a password, log "
               "in, then run tools. Treat as a confirmed compromise: isolate the machine, reset the account's password "
               "and review everything the user did after the login."),
    condition={"all": [{"field": "payload.category", "op": "exists", "value": True}]},
    mitre=("T1110", "T1078", "T1059"),
)
_validate_rule(GUESSED_LOGIN_THEN_ACTIVITY)
SEQUENCE_RULES = (GUESSED_LOGIN_THEN_ACTIVITY,)


def _fields(payload):
    extensions = payload.get("extensions") if isinstance(payload, dict) else None
    fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
    return fields if isinstance(fields, dict) else {}


def entities(payload, event):
    """Machine, user and source IP of an event, normalised for joining (lowercase, no domain prefix)."""
    fields = _fields(payload)
    user = fields.get("user.name") or fields.get("ssh.user")
    if isinstance(user, str):
        user = user.rsplit("\\", 1)[-1].strip().lower() or None
    host = fields.get("host.name") or (event or {}).get("source_instance_id")
    return {"host": host.strip().lower() if isinstance(host, str) and host.strip() else None,
            "user": user if isinstance(user, str) else None,
            "source_ip": fields.get("source.ip") if isinstance(fields.get("source.ip"), str) else None}


def find_initial(connection, tenant_id, found_entities, now=None):
    """The most recent guessed-login alert for the same user and machine within WINDOW, or None."""
    if not found_entities.get("user") or not found_entities.get("host"):
        return None
    since = utc_text((now or utc_now()) - timedelta(seconds=WINDOW))
    placeholders = ",".join("?" for _ in INITIAL_RULES)
    for row in connection.execute(
            f"""SELECT alert_id,rule_id,detected_at,rationale_json FROM detection_alerts
                WHERE tenant_id=? AND rule_id IN ({placeholders}) AND detected_at>=?
                ORDER BY detected_at DESC, alert_id LIMIT 50""", (tenant_id, *INITIAL_RULES, since)).fetchall():
        try:
            earlier = (json.loads(row["rationale_json"] or "{}").get("entities") or {})
        except ValueError:
            continue
        if earlier.get("user") == found_entities["user"] and earlier.get("host") == found_entities["host"]:
            return {"alert_id": row["alert_id"], "rule_id": row["rule_id"], "detected_at": row["detected_at"],
                    "source_ip": earlier.get("source_ip")}
    return None


def story_clauses(initial, follow_ups, found_entities):
    return [
        {"field": "sequence.step1_alert", "op": "eq", "expected": initial["rule_id"], "observed": initial["alert_id"]},
        {"field": "sequence.step1_time", "op": "lte", "expected": f"{WINDOW}s before", "observed": initial["detected_at"]},
        {"field": "sequence.attacker_ip", "op": "eq", "expected": initial.get("source_ip"), "observed": initial.get("source_ip")},
        {"field": "sequence.step2_rules", "op": "in", "expected": "post-exploitation rules", "observed": sorted(follow_ups)},
        {"field": "sequence.user", "op": "eq", "expected": found_entities["user"], "observed": found_entities["user"]},
        {"field": "sequence.host", "op": "eq", "expected": found_entities["host"], "observed": found_entities["host"]},
    ]

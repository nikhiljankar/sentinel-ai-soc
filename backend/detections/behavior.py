"""Behavior (multi-event) detection rules evaluated inline with detection.

Single-event rules in rules.py look at one event. These rules look at the
recent history of the same tenant and collector workload (the rows the
collector's database context may read) to recognize attack patterns:

- SSH brute force: the Nth authentication failure from one source IP inside a
  window. Fires exactly when the count reaches the threshold, so one burst
  raises one alert, not one per attempt.
- Success after failures: a successful login from a source IP that failed
  repeatedly just before (possible password guessing that worked).
- New source for a user: a successful login from a source IP never seen
  before for that user, when the user has logged in before.

History is read from the most recent HISTORY_LIMIT normalized events, so cost
is bounded per event. Deterministic: the same history gives the same result.
"""
import json
from dataclasses import dataclass
from datetime import datetime, timedelta

from backend.detections.rules import DetectionRule, _validate_rule

HISTORY_LIMIT = 2000


@dataclass(frozen=True)
class BehaviorSpec:
    kind: str                 # "threshold" | "user_multi_source" | "success_after_failures" | "new_source" | "admin_fanout"
    window_seconds: int
    threshold: int


SSH_BRUTE_FORCE = DetectionRule(
    rule_id="drl_sentinel_auth_bruteforce_source",
    version=1, enabled=True, alert_severity="high",
    title="Brute-force login attempts from one source",
    description="Fires when one source IP reaches 5 authentication failures within 10 minutes.",
    rationale=("Repeated failures from a single address in a short window indicate password "
               "guessing. The alert fires once, when the threshold is reached."),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "authentication"},
        {"field": "payload.outcome", "op": "eq", "value": "failure"},
    ]},
    mitre=("T1110.001",),
)
SUCCESS_AFTER_FAILURES = DetectionRule(
    rule_id="drl_sentinel_auth_success_after_failures",
    version=1, enabled=True, alert_severity="critical",
    title="Successful login after repeated failures",
    description="Fires when a login succeeds from a source IP with 3 or more failures in the previous 15 minutes.",
    rationale=("A success right after repeated failures from the same address may mean a guessed "
               "password. Treat as a possible account compromise until reviewed."),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "authentication"},
        {"field": "payload.outcome", "op": "eq", "value": "success"},
    ]},
    mitre=("T1110", "T1078"),
)
NEW_SOURCE_FOR_USER = DetectionRule(
    rule_id="drl_sentinel_auth_new_source_for_user",
    version=1, enabled=True, alert_severity="low",
    title="Login from a new source for this user",
    description="Fires when a user who has logged in before succeeds from a source IP not seen for them.",
    rationale=("A first login from an unfamiliar address is common but worth a quick review, "
               "especially together with other alerts."),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "authentication"},
        {"field": "payload.outcome", "op": "eq", "value": "success"},
    ]},
    mitre=("T1078",),
)

ACCOUNT_ATTACK_MULTI_SOURCE = DetectionRule(
    rule_id="drl_sentinel_auth_account_multi_source",
    version=1, enabled=True, alert_severity="high",
    title="One account attacked from several sources",
    description=("Fires when one user name reaches 5 authentication failures within 10 minutes "
                 "coming from 2 or more source IPs."),
    rationale=("Failures for the same account spread over several addresses avoid per-IP "
               "brute-force limits (distributed guessing or credential stuffing). Check whether "
               "the account was later used successfully."),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "authentication"},
        {"field": "payload.outcome", "op": "eq", "value": "failure"},
    ]},
    mitre=("T1110.003", "T1110.004"),
)

LATERAL_ADMIN_FANOUT = DetectionRule(
    rule_id="drl_sentinel_net_lateral_admin_fanout",
    version=1, enabled=True, alert_severity="high",
    title="One machine connecting to admin services on many machines",
    description=("Fires when one internal machine opens admin connections (SSH, SMB, RDP, WinRM, RPC, VNC) to 3 "
                 "different internal machines within 10 minutes (seen by the network sensor)."),
    rationale=("Attackers spread from one compromised machine to others through admin services (PsExec, remote "
               "PowerShell, RDP, SSH). Ordinary users rarely do this; admins and management servers may - check "
               "who uses the source machine and what ran on the targets around this time."),
    condition={"all": [
        {"field": "payload.category", "op": "eq", "value": "network"},
        {"field": "payload.activity", "op": "eq", "value": "admin_connection"},
    ]},
    mitre=("T1021", "T1570"),
)

ADMIN_CONNECTION = "admin_connection"  # history marker: network admin connections (never an auth outcome)

BEHAVIOR_RULES = (
    (SSH_BRUTE_FORCE, BehaviorSpec("threshold", 600, 5)),
    (ACCOUNT_ATTACK_MULTI_SOURCE, BehaviorSpec("user_multi_source", 600, 5)),
    (SUCCESS_AFTER_FAILURES, BehaviorSpec("success_after_failures", 900, 3)),
    (NEW_SOURCE_FOR_USER, BehaviorSpec("new_source", 0, 1)),
    (LATERAL_ADMIN_FANOUT, BehaviorSpec("admin_fanout", 600, 3)),
)

for _rule, _spec in BEHAVIOR_RULES:
    _validate_rule(_rule)


def _fields(payload):
    extensions = payload.get("extensions") if isinstance(payload, dict) else None
    fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
    return fields if isinstance(fields, dict) else {}


def _when(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def _history(connection, tenant_id, workload_id, event_id):
    rows = connection.execute(
        """SELECT event_id,event_time,ingested_at,payload_json FROM security_events
           WHERE tenant_id=? AND workload_id=? AND record_kind='normalized' AND event_id<>?
           ORDER BY ingested_at DESC LIMIT ?""",
        (tenant_id, workload_id, event_id, HISTORY_LIMIT),
    ).fetchall()
    history = []
    for row in rows:
        payload = json.loads(row["payload_json"])
        entry = history_entry(payload, _when(row["event_time"]) or _when(row["ingested_at"]))
        if entry is not None:
            history.append(entry)
    return history


def history_entry(payload, moment):
    """(moment, outcome, fields) kept for behavior rules, or None. Admin connections carry a marker outcome."""
    if moment is None or not isinstance(payload, dict):
        return None
    if payload.get("category") == "authentication":
        return moment, payload.get("outcome"), _fields(payload)
    if payload.get("category") == "network" and payload.get("activity") == ADMIN_CONNECTION:
        return moment, ADMIN_CONNECTION, _fields(payload)
    return None


def evaluate_behavior(connection, *, tenant_id, spec, context, event_id, ingested_at):
    """Return (matched, clause_records) for one behavior spec against this event."""
    now = _when(context["event"].get("event_time")) or _when(ingested_at)
    fields = _fields(context["payload"])
    if not isinstance(fields.get("source.ip"), str) or now is None:
        return False, []
    history = _history(connection, tenant_id, context["event"]["workload_id"], event_id)
    return decide(spec, fields, now, history)


def decide(spec, fields, now, history):
    """Pure decision for one event: same answer for live detection and for backtests.

    history: [(moment, outcome, source_fields)] of earlier authentication events of the
    same workload (newest first or any order), excluding this event.
    """
    source_ip = fields.get("source.ip")
    user = fields.get("ssh.user") or fields.get("user.name")
    if not isinstance(source_ip, str) or now is None:
        return False, []

    if spec.kind == "threshold":
        start = now - timedelta(seconds=spec.window_seconds)
        prior = sum(1 for moment, outcome, other in history
                    if outcome == "failure" and other.get("source.ip") == source_ip and start <= moment <= now)
        count = prior + 1  # include this event
        matched = count == spec.threshold
        observed = count
    elif spec.kind == "success_after_failures":
        start = now - timedelta(seconds=spec.window_seconds)
        observed = sum(1 for moment, outcome, other in history
                       if outcome == "failure" and other.get("source.ip") == source_ip and start <= moment <= now)
        matched = observed >= spec.threshold
    elif spec.kind == "user_multi_source":
        if not isinstance(user, str):
            return False, []
        start = now - timedelta(seconds=spec.window_seconds)
        sources = [other.get("source.ip") for moment, outcome, other in history
                   if outcome == "failure" and (other.get("ssh.user") or other.get("user.name")) == user
                   and start <= moment <= now]
        observed = len(sources) + 1  # include this event
        distinct = len({ip for ip in sources if isinstance(ip, str)} | {source_ip})
        matched = observed == spec.threshold and distinct >= 2
    elif spec.kind == "admin_fanout":
        target = fields.get("destination.ip")
        if not isinstance(target, str):
            return False, []
        start = now - timedelta(seconds=spec.window_seconds)
        earlier = {other.get("destination.ip") for moment, outcome, other in history
                   if outcome == ADMIN_CONNECTION and other.get("source.ip") == source_ip and start <= moment <= now}
        earlier.discard(None)
        observed = len(earlier | {target})
        matched = target not in earlier and observed == spec.threshold  # once, when the Nth machine is reached
    elif spec.kind == "new_source":
        if not isinstance(user, str):
            return False, []
        earlier = [other for moment, outcome, other in history
                   if outcome == "success" and (other.get("ssh.user") or other.get("user.name")) == user and moment <= now]
        seen_here = any(other.get("source.ip") == source_ip for other in earlier)
        matched = bool(earlier) and not seen_here
        observed = len(earlier)
    else:
        return False, []

    if not matched:
        return False, []
    return True, [
        {"field": "behavior.kind", "op": "eq", "expected": spec.kind, "observed": spec.kind},
        {"field": "behavior.source_ip", "op": "eq", "expected": source_ip, "observed": source_ip},
        {"field": "behavior.user", "op": "eq", "expected": user, "observed": user},
        {"field": "behavior.count", "op": "gte" if spec.kind != "threshold" else "eq",
         "expected": spec.threshold, "observed": observed},
        {"field": "behavior.window_seconds", "op": "eq", "expected": spec.window_seconds,
         "observed": spec.window_seconds},
    ]

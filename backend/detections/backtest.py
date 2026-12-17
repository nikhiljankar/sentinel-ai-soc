"""Backtest one rule with proposed tuning over stored events (H2b part B).

Replays the tenant's normalized events in time order through the SAME decision code as
live detection (rules.evaluate, behavior.decide, intel.evaluate_intel) and the SAME
tuning logic (exceptions, suppression), once with today's settings and once with the
proposed ones. Nothing is written. Bounded: at most MAX_EVENTS events from at most 7
days. Threat-intel matches use today's indicators (state at replay time).
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from backend.detections import tuning
from backend.detections.behavior import BEHAVIOR_RULES, HISTORY_LIMIT, decide, history_entry
from backend.detections.engine import RuleEvaluationError, evaluate
from backend.detections.intel import THREAT_INTEL_MATCH, evaluate_intel
from backend.detections.rules import RULES

MAX_EVENTS = 20_000
MAX_DAYS = 7


def _when(text):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")) if isinstance(text, str) else None
    except ValueError:
        return None


def _matcher(connection, tenant_id, rule_id):
    """Return a function(event, payload, context, history) -> matched (bool)."""
    single = {rule.rule_id: rule for rule in RULES}
    behavior = {rule.rule_id: (rule, spec) for rule, spec in BEHAVIOR_RULES}
    if rule_id in single:
        rule = single[rule_id]

        def match(_row, _payload, context, _history, _spec):
            try:
                return evaluate(rule, context)[0]
            except RuleEvaluationError:
                return False
        return match, None
    if rule_id in behavior:
        rule, spec = behavior[rule_id]

        def match(row, payload, context, history, effective_spec):
            try:
                if not evaluate(rule, context)[0]:
                    return False
            except RuleEvaluationError:
                return False
            now = _when(row["event_time"]) or _when(row["ingested_at"])
            fields = tuning._fields(payload)
            return decide(effective_spec, fields, now, history)[0]
        return match, spec
    if rule_id == THREAT_INTEL_MATCH.rule_id:
        def match(row, payload, _context, _history, _spec):
            return evaluate_intel(connection, tenant_id=tenant_id, payload=payload, now_text=row["ingested_at"])[0]
        return match, None
    raise KeyError(rule_id)


def run(connection, *, tenant_id, rule_id, current: tuning.Tuning, proposed: tuning.RuleSetting,
        days: int, now) -> dict:
    from backend.detections.service import (
        _event_context,  # same context builder as live detection
    )

    days = max(1, min(days, MAX_DAYS))
    match, spec = _matcher(connection, tenant_id, rule_id)
    scenarios = {
        "current": current,
        "proposed": tuning.Tuning({**current.settings, rule_id: proposed}, current.exceptions),
    }
    since = (now - timedelta(days=days)).isoformat(timespec="microseconds").replace("+00:00", "Z")
    rows = connection.execute(
        """SELECT event_id,workload_id,event_time,time_quality,ingested_at,source_event_id,source_id,
                  source_instance_id,source_product,source_product_version,connector_id,payload_json
           FROM security_events WHERE tenant_id=? AND record_kind='normalized' AND ingested_at>=?
           ORDER BY ingested_at, event_id LIMIT ?""", (tenant_id, since, MAX_EVENTS + 1)).fetchall()
    truncated = len(rows) > MAX_EVENTS
    rows = rows[:MAX_EVENTS]
    histories = defaultdict(list)  # workload -> [(moment, outcome, fields)] newest last
    results = {name: {"alerts": 0, "excepted": 0, "suppressed": 0} for name in scenarios}
    last_alert = {name: {} for name in scenarios}
    sources = Counter()
    for row in rows:
        payload = json.loads(row["payload_json"])
        context = _event_context(
            normalized_payload=payload, source_event_id=row["source_event_id"], event_time=row["event_time"],
            time_quality=row["time_quality"], source_id=row["source_id"],
            source_instance_id=row["source_instance_id"], source_product=row["source_product"],
            source_product_version=row["source_product_version"], connector_id=row["connector_id"],
            workload_id=row["workload_id"])
        history = list(reversed(histories[row["workload_id"]][-HISTORY_LIMIT:]))
        moment = _when(row["event_time"]) or _when(row["ingested_at"])
        decided = {}
        for name, scenario in scenarios.items():
            setting = scenario.setting(rule_id)
            if not setting.enabled:
                continue
            effective_spec = scenario.apply_spec(rule_id, spec) if spec else None
            cache_key = (effective_spec.threshold, effective_spec.window_seconds) if effective_spec else None
            if cache_key not in decided:
                decided[cache_key] = match(row, payload, context, history, effective_spec)
            if not decided[cache_key]:
                continue
            if scenario.exception_for(rule_id, payload):
                results[name]["excepted"] += 1
                continue
            key = scenario.suppression_key(rule_id, payload)
            if key and moment is not None:
                previous = last_alert[name].get(key)
                if previous is not None and moment - previous <= timedelta(seconds=setting.suppress_window_seconds):
                    results[name]["suppressed"] += 1
                    continue
                last_alert[name][key] = moment
            results[name]["alerts"] += 1
            if name == "proposed":
                sources[tuning._fields(payload).get("source.ip") or "(no source IP)"] += 1
        entry = history_entry(payload, moment)  # same history as live detection
        if entry is not None:
            histories[row["workload_id"]].append(entry)
    return {"rule_id": rule_id, "days": days, "events_scanned": len(rows), "truncated": truncated,
            "current": results["current"], "proposed": results["proposed"],
            "top_sources": [{"source": ip, "alerts": n} for ip, n in sources.most_common(5)],
            "note": "Threat-intel matches use today's indicators." if rule_id == THREAT_INTEL_MATCH.rule_id else None}

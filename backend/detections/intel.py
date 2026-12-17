"""Threat-intelligence match rule: an event observable equals a stored indicator.

Observables come only from well-known, namespaced source fields of the
accepted event (bounded, validated through the same normalizer as indicators).
Lookups run in the detection transaction, which is already bound to the
event's tenant, so a tenant can only match its own indicators.
"""
from __future__ import annotations

from backend.detections.rules import DetectionRule, _validate_rule
from backend.threat_intel.indicators import IndicatorError, normalize, url_host

THREAT_INTEL_MATCH = DetectionRule(
    rule_id="drl_sentinel_threat_intel_match",
    version=1, enabled=True, alert_severity="high",
    title="Event matches a threat intelligence indicator",
    description=("Fires when an IP, domain, URL or file hash in the event equals an active, "
                 "unexpired indicator from a feed or an analyst import."),
    rationale=("Known-bad infrastructure or files seen in your own telemetry is strong evidence "
               "of malicious activity. Check the indicator source and confidence before acting."),
    condition={"all": [{"field": "payload.category", "op": "exists", "value": True}]},
)
_validate_rule(THREAT_INTEL_MATCH)

FIELD_TYPES = {
    "source.ip": "ip", "destination.ip": "ip", "client.ip": "ip", "server.ip": "ip",
    "source.domain": "domain", "destination.domain": "domain", "client.domain": "domain",
    "server.domain": "domain", "url.domain": "domain", "dns.question.name": "domain",
    "url.full": "url", "url.original": "url",
    "file.hash.sha256": "sha256", "file.hash.sha1": "sha1", "file.hash.md5": "md5",
    "process.hash.sha256": "sha256", "process.hash.sha1": "sha1", "process.hash.md5": "md5",
}


def observables(payload) -> list[tuple[str, str, str]]:
    """(type, normalized value, field) for every recognised field in the event."""
    extensions = payload.get("extensions") if isinstance(payload, dict) else None
    fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
    if not isinstance(fields, dict):
        return []
    found, seen = [], set()
    for field, kind in FIELD_TYPES.items():
        raw = fields.get(field)
        if not isinstance(raw, str):
            continue
        try:
            value = normalize(kind, raw)
        except IndicatorError:
            continue
        candidates = [(kind, value)]
        if kind == "url" and (host := url_host(value)):
            candidates.append(("domain", host))
        for item in candidates:
            if item not in seen:
                seen.add(item)
                found.append((item[0], item[1], field))
    return found


def evaluate_intel(connection, *, tenant_id, payload, now_text):
    """Return (matched, clause_records) for the threat-intel rule."""
    from backend.threat_intel.service import match_observables

    seen = observables(payload)
    if not seen:
        return False, []
    hits = match_observables(connection, tenant_id, [(t, v) for t, v, _f in seen], now_text)
    if not hits:
        return False, []
    where = {(t, v): f for t, v, f in seen}
    return True, [
        {"field": f"intel.{where.get((hit['indicator_type'], hit['value']), 'event')}",
         "op": "eq", "expected": hit["value"], "observed": hit["value"],
         "indicator_id": hit["indicator_id"], "indicator_type": hit["indicator_type"],
         "source": hit["source"], "verdict": hit["verdict"], "confidence": hit["confidence"]}
        for hit in hits
    ]

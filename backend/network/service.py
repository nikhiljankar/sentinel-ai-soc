"""Network overview for the dashboard: a bounded, tenant-scoped, audited summary of network-sensor events.

Reads the most recent sensor events of the tenant (product "suricata", at most MAX_EVENTS) in the chosen
window and aggregates them in Python; alert counts per network rule are added when the user may read alerts.
"""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import timedelta

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError

MAX_EVENTS = 20000
HOURS = (1, 24, 168)
NETWORK_RULE_PREFIX = "drl_sentinel_net_"


def _fields(payload):
    extensions = payload.get("extensions") if isinstance(payload, dict) else None
    fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
    return fields if isinstance(fields, dict) else {}


def _top(counter, limit=8):
    return [{"value": value, "count": count} for value, count in counter.most_common(limit)]


def summarize(rows):
    """Aggregate decoded sensor events: [(event_id, time, payload)] newest first."""
    activity, signatures, attackers, domains, sites = Counter(), Counter(), Counter(), Counter(), Counter()
    scans, beacons, admin_pairs = [], [], Counter()
    for event_id, when, payload in rows:
        if not isinstance(payload, dict) or payload.get("category") != "network":
            continue
        fields, kind = _fields(payload), payload.get("activity")
        activity[kind] += 1
        if kind == "ids_alert":
            signatures[str(fields.get("ids.signature") or "?")[:200]] += 1
            if fields.get("source.ip"):
                attackers[str(fields["source.ip"])] += 1
        elif kind == "dns_query" and fields.get("dns.question.name"):
            domains[str(fields["dns.question.name"])[:253]] += 1
        elif kind == "tls_connection" and fields.get("tls.sni"):
            sites[str(fields["tls.sni"])[:253]] += 1
        elif kind == "port_scan" and len(scans) < 20:
            scans.append({"event_id": event_id, "time": when, "source": fields.get("source.ip"),
                          "kind": fields.get("scan.kind"), "ports": fields.get("scan.ports_probed"),
                          "hosts": fields.get("scan.hosts_probed"), "answered": fields.get("scan.answered_ports") or None})
        elif kind == "beacon_suspected" and len(beacons) < 20:
            beacons.append({"event_id": event_id, "time": when, "source": fields.get("source.ip"),
                            "destination": fields.get("destination.domain") or fields.get("destination.ip"),
                            "port": fields.get("destination.port"), "interval_seconds": fields.get("beacon.interval_seconds"),
                            "connections": fields.get("beacon.connections")})
        elif kind == "admin_connection" and fields.get("source.ip") and fields.get("destination.ip"):
            admin_pairs[(fields["source.ip"], fields["destination.ip"], fields.get("network.service") or "?")] += 1
    return {
        "activity": dict(activity),
        "top_signatures": _top(signatures), "top_attackers": _top(attackers),
        "top_domains": _top(domains), "top_tls_sites": _top(sites),
        "scans": scans, "beacons": beacons,
        "admin_connections": [{"source": s, "destination": d, "service": svc, "count": n}
                              for (s, d, svc), n in admin_pairs.most_common(15)],
    }


def network_overview(*, principal, hours, request_id, source_ip):
    if "events:read" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    if hours not in HOURS:
        raise EventServiceError(422, f"hours must be one of {HOURS}")
    since = utc_text(utc_now() - timedelta(hours=hours))
    try:
        with get_database_backend().transaction() as connection:
            rows = connection.execute(
                """SELECT event_id,event_time,ingested_at,payload_json FROM security_events
                   WHERE tenant_id=? AND record_kind='normalized' AND source_product='suricata' AND ingested_at>=?
                   ORDER BY ingested_at DESC LIMIT ?""", (principal.tenant_id, since, MAX_EVENTS + 1)).fetchall()
            truncated = len(rows) > MAX_EVENTS
            decoded = []
            for row in rows[:MAX_EVENTS]:
                try:
                    decoded.append((row["event_id"], row["event_time"] or row["ingested_at"], json.loads(row["payload_json"] or "{}")))
                except ValueError:
                    continue
            result = summarize(decoded)
            result.update({"hours": hours, "events": len(decoded), "truncated": truncated, "alerts": None})
            if "alerts:read" in principal.permissions:
                counts = connection.execute(
                    """SELECT rule_id, severity, COUNT(*) AS n,
                              SUM(CASE WHEN status <> 'resolved' THEN 1 ELSE 0 END) AS open
                       FROM detection_alerts WHERE tenant_id=? AND detected_at>=? AND rule_id LIKE ?
                       GROUP BY rule_id, severity ORDER BY n DESC""",
                    (principal.tenant_id, since, NETWORK_RULE_PREFIX + "%")).fetchall()
                result["alerts"] = [{"rule_id": r["rule_id"], "severity": r["severity"], "count": r["n"], "open": r["open"]}
                                    for r in counts]
            append_event_audit(connection, tenant_id=principal.tenant_id, actor_type="user", actor_id=principal.user_id,
                               action="network.overview.viewed", resource_type="network_overview",
                               resource_id=f"last_{hours}h", request_id=request_id, source_ip=source_ip)
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Network overview unavailable") from exc
    return result

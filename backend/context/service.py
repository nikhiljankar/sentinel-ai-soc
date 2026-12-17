"""Analyst context ("Key facts") for one event or alert (H2).

Answers the questions an analyst asks first - who, from where, to where, which machine,
how, what else happened - from data the platform already holds. Computed at read time,
so asset criticality, threat-intel and vulnerability facts are always current.

Security: everything is read inside the caller's tenant (RLS-bound connection), and a
section is included only when the caller holds the permission for that data
(threat_intel:read, assets:read, vulnerabilities:read, alerts:read). Scans of history
are bounded (RECENT_LIMIT / HISTORY_LIMIT rows), so cost per request is capped.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timedelta

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError

TIMELINE_MINUTES = 15
RECENT_HOURS = 24
RECENT_LIMIT = 2000
HISTORY_LIMIT = 5000
PRIVILEGED_USERS = {"root", "admin", "administrator", "sentinel-admin"}


_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
_SHARED = [ipaddress.ip_network("100.64.0.0/10")]  # carrier-grade NAT
_DOCUMENTATION = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def ip_scope(value) -> str | None:
    """What kind of address this is, as an analyst means it.

    private (RFC 1918 / ULA internal networks), shared (carrier-grade NAT), documentation
    (example/test ranges), loopback, link_local, multicast, unspecified, reserved, public.
    Python's is_private also covers documentation ranges; those are reported separately
    so an example address is never mistaken for an internal machine.
    """
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    for name in ("loopback", "unspecified", "link_local", "multicast"):
        if getattr(address, f"is_{name}"):
            return name
    for scope, networks in (("private", _PRIVATE), ("shared", _SHARED), ("documentation", _DOCUMENTATION)):
        if any(address.version == n.version and address in n for n in networks):
            return scope
    return "public" if address.is_global else "reserved"


def _fields(payload):
    extensions = payload.get("extensions") if isinstance(payload, dict) else None
    fields = extensions.get("source_fields") if isinstance(extensions, dict) else None
    return fields if isinstance(fields, dict) else {}


def _text(value, limit=200):
    return str(value)[:limit] if value not in (None, "") else None


def _when(text):
    if not isinstance(text, str):
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


from backend.detections.decode import decode_powershell  # noqa: E402  (shared with the detection rules)


def _keys(payload):
    fields = _fields(payload)
    return {
        "user": _text(fields.get("user.name") or fields.get("ssh.user"), 128),
        "user_id": _text(fields.get("user.id"), 128),
        "ip": _text(fields.get("source.ip"), 64),
        "host": _text(fields.get("host.name"), 253),
    }


def _row_event(row):
    payload = json.loads(row["payload_json"])
    return {"event_id": row["event_id"], "time": row["event_time"] or row["ingested_at"],
            "ingested_at": row["ingested_at"], "payload": payload, "keys": _keys(payload)}


def _asset(connection, tenant_id, *, host=None, ip=None):
    columns = "a.id,a.name,a.asset_type,a.criticality,a.environment,a.owner_team,a.lifecycle_state"
    if host:
        row = connection.execute(
            f"""SELECT {columns} FROM assets a WHERE a.tenant_id=?
                AND (lower(a.hostname)=lower(?) OR lower(a.name)=lower(?))
                ORDER BY a.id LIMIT 1""", (tenant_id, host, host)).fetchone()
        if row is None:
            row = connection.execute(
                f"""SELECT {columns} FROM assets a JOIN asset_identifiers i
                      ON i.tenant_id=a.tenant_id AND i.asset_id=a.id
                    WHERE a.tenant_id=? AND i.identifier_type IN ('hostname','fqdn')
                      AND lower(i.identifier_value)=lower(?) ORDER BY a.id LIMIT 1""",
                (tenant_id, host)).fetchone()
    elif ip:
        row = connection.execute(
            f"""SELECT {columns} FROM assets a JOIN asset_identifiers i
                  ON i.tenant_id=a.tenant_id AND i.asset_id=a.id
                WHERE a.tenant_id=? AND i.identifier_type='ip' AND i.identifier_value=?
                ORDER BY a.id LIMIT 1""", (tenant_id, ip)).fetchone()
    else:
        return None
    return dict(row) if row else None


def _vulnerabilities(connection, tenant_id, asset_id):
    row = connection.execute(
        """SELECT COUNT(*) AS open,
                  SUM(CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END) AS kev,
                  SUM(CASE WHEN f.severity IN ('critical','high') THEN 1 ELSE 0 END) AS critical_high
           FROM vulnerability_findings f
           LEFT JOIN kev_catalog k ON k.tenant_id=f.tenant_id AND k.cve_id=f.cve_id
           WHERE f.tenant_id=? AND f.asset_id=? AND f.status='open'""", (tenant_id, asset_id)).fetchone()
    return {"open": row["open"] or 0, "known_exploited": row["kev"] or 0, "critical_or_high": row["critical_high"] or 0}


def _idp_roles(history, user_id):
    """Roles currently held according to identity-provider role events (oldest first)."""
    roles = {}
    for event in sorted(history, key=lambda e: e["ingested_at"]):
        fields = _fields(event["payload"])
        if fields.get("iam.target_user_id") != user_id or not fields.get("iam.roles"):
            continue
        activity = event["payload"].get("activity")
        for role in str(fields["iam.roles"]).split(","):
            if activity in ("role_granted", "privileged_role_granted"):
                roles[role] = activity == "privileged_role_granted"
            elif activity == "role_revoked":
                roles.pop(role, None)
    return [{"role": name, "privileged": privileged} for name, privileged in sorted(roles.items())]


def build_context(connection, *, principal, event_id):
    tenant_id, permissions = principal.tenant_id, principal.permissions
    row = connection.execute(
        """SELECT event_id,event_time,ingested_at,payload_json,source_product,source_instance_id
           FROM security_events WHERE tenant_id=? AND event_id=? AND record_kind='normalized'""",
        (tenant_id, event_id)).fetchone()
    if row is None:
        raise EventServiceError(404, "Security event not found")
    event = _row_event(row)
    payload, keys, fields = event["payload"], event["keys"], _fields(event["payload"])
    moment = _when(event["time"]) or _when(event["ingested_at"]) or utc_now()
    since = utc_text(moment - timedelta(hours=RECENT_HOURS))
    recent = [_row_event(r) for r in connection.execute(
        """SELECT event_id,event_time,ingested_at,payload_json FROM security_events
           WHERE tenant_id=? AND record_kind='normalized' AND ingested_at>=?
           ORDER BY ingested_at DESC LIMIT ?""", (tenant_id, since, RECENT_LIMIT)).fetchall()]
    older = [_row_event(r) for r in connection.execute(
        """SELECT event_id,event_time,ingested_at,payload_json FROM security_events
           WHERE tenant_id=? AND record_kind='normalized' AND ingested_at<?
           ORDER BY ingested_at DESC LIMIT ?""", (tenant_id, since, HISTORY_LIMIT)).fetchall()]

    def related(other):
        k = other["keys"]
        return ((keys["ip"] and k["ip"] == keys["ip"]) or (keys["user"] and k["user"] == keys["user"])
                or (keys["host"] and k["host"] == keys["host"]))

    # --- who
    user = keys["user"]
    who = None
    if user or keys["user_id"]:
        roles = _idp_roles(recent + older, keys["user_id"]) if keys["user_id"] else []
        seen_before = any(o["keys"]["user"] == user for o in older) if user else None
        who = {"user": user, "user_id": keys["user_id"],
               "privileged_account": bool(user and user.lower() in PRIVILEGED_USERS) or any(r["privileged"] for r in roles),
               "idp_roles": roles, "account_unknown": bool(fields.get("ssh.invalid_user")) or None,
               "seen_before_24h": seen_before}

    # --- from where
    source = None
    if keys["ip"]:
        window = [e for e in recent if e["keys"]["ip"] == keys["ip"]]
        failures = [e for e in window if e["payload"].get("outcome") == "failure"]
        previous = [o for o in older if o["keys"]["ip"] == keys["ip"]]
        source = {"ip": keys["ip"], "scope": ip_scope(keys["ip"]), "port": fields.get("source.port"),
                  "workstation": _text(fields.get("source.workstation"), 128),
                  "last_24h": {"events": len(window), "failures": len(failures),
                               "successes": sum(1 for e in window if e["payload"].get("outcome") == "success"),
                               "distinct_users": len({e["keys"]["user"] for e in window if e["keys"]["user"]})},
                  "first_seen": min((o["time"] for o in previous), default=None) or
                                min((e["time"] for e in window), default=None),
                  "new_source": not previous}
        if source["scope"] == "public":
            from backend.context.geo import lookup
            source["geo"] = lookup(keys["ip"])
        if "assets:read" in permissions:
            source["asset"] = _asset(connection, tenant_id, ip=keys["ip"])
        if "threat_intel:read" in permissions:
            from backend.detections.intel import observables
            from backend.threat_intel.service import match_observables
            hits = match_observables(connection, tenant_id, [(t, v) for t, v, _f in observables(payload)],
                                     utc_text(utc_now()))
            source["threat_intel"] = [{"value": h["value"], "type": h["indicator_type"], "source": h["source"],
                                       "verdict": h["verdict"], "confidence": h["confidence"]} for h in hits]

    destination = None
    if fields.get("destination.ip") or fields.get("destination.port"):
        destination = {"ip": _text(fields.get("destination.ip"), 64), "port": fields.get("destination.port"),
                       "scope": ip_scope(fields.get("destination.ip"))}
        if destination["scope"] == "public":
            from backend.context.geo import lookup
            destination["geo"] = lookup(destination["ip"])

    # --- which machine
    host = None
    target_ip = _text(fields.get("destination.ip"), 64) if payload.get("category") == "network" else None
    if target_ip:  # network sensor events: the machine is the target, not the sensor
        host = {"name": target_ip, "role": "target"}
        if "assets:read" in permissions:
            asset = _asset(connection, tenant_id, ip=target_ip)
            host["asset"] = asset
            if asset and "vulnerabilities:read" in permissions:
                host["vulnerabilities"] = _vulnerabilities(connection, tenant_id, asset["id"])
    elif keys["host"] or row["source_instance_id"]:
        name = keys["host"] or row["source_instance_id"]
        host = {"name": name}
        if "assets:read" in permissions:
            asset = _asset(connection, tenant_id, host=name)
            host["asset"] = asset
            if asset and "vulnerabilities:read" in permissions:
                host["vulnerabilities"] = _vulnerabilities(connection, tenant_id, asset["id"])

    # --- how
    how = {"category": payload.get("category"), "activity": payload.get("activity"),
           "outcome": payload.get("outcome"),
           "method": _text(fields.get("ssh.method") or fields.get("idp.grant_type") or fields.get("auth.method"), 64),
           "failure_reason": _text(fields.get("idp.error") or fields.get("auth.failure_reason"), 128) or
                             ("unknown account" if fields.get("ssh.invalid_user") else None),
           "elevated": True if fields.get("privilege.elevated") is True else None,
           "product": row["source_product"]}

    # --- which program (endpoint telemetry)
    process = None
    if fields.get("process.command_line") or fields.get("process.executable") or fields.get("process.name"):
        effective = _text(fields.get("user.effective.name"), 128)
        executable = _text(fields.get("process.executable"), 512)
        process = {"name": _text(fields.get("process.name"), 128), "executable": executable,
                   "command_line": _text(fields.get("process.command_line"), 1024),
                   "pid": fields.get("process.pid"),
                   "working_directory": _text(fields.get("process.working_directory"), 512),
                   "user": user, "effective_user": effective,
                   "ran_as_other_user": bool(effective and user and effective != user) or None,
                   "from_temp_folder": bool(executable and (executable.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or
                                                            re.match(r"(?i)^[a-z]:\\(users\\public|windows\\temp|perflogs)\\", executable))) or None,
                   "tty": _text(fields.get("process.tty"), 32), "session": _text(fields.get("process.session"), 32),
                   "integrity": _text(fields.get("process.integrity"), 16),
                   "sha256": _text(fields.get("process.hash.sha256"), 64),
                   "parent": None}
        if fields.get("process.parent.name") or fields.get("process.parent.pid"):
            process["parent"] = {"name": _text(fields.get("process.parent.name"), 128),
                                 "pid": fields.get("process.parent.pid"),
                                 "executable": _text(fields.get("process.parent.executable"), 512),
                                 "command_line": _text(fields.get("process.parent.command_line"), 1024)}
        if fields.get("file.path"):
            process["file"] = _text(fields.get("file.path"), 512)
        process["decoded_command"] = decode_powershell(fields.get("process.command_line"))

    # --- network (sensor) details
    network = None
    if payload.get("category") == "network" or fields.get("ids.signature") or fields.get("scan.kind"):
        network = {"transport": _text(fields.get("network.transport"), 16), "protocol": _text(fields.get("network.protocol"), 32),
                   "sensor": _text(fields.get("observer.name"), 128), "ids": None, "dns": _text(fields.get("dns.question.name"), 253),
                   "http": None, "tls": None, "scan": None, "service": _text(fields.get("network.service"), 32),
                   "beacon": None}
        if fields.get("beacon.interval_seconds") is not None:
            network["beacon"] = {"interval_seconds": fields.get("beacon.interval_seconds"),
                                 "jitter_percent": fields.get("beacon.jitter_percent"),
                                 "connections": fields.get("beacon.connections")}
        if fields.get("ids.signature"):
            network["ids"] = {"signature": _text(fields.get("ids.signature"), 300), "signature_id": fields.get("ids.signature_id"),
                              "category": _text(fields.get("ids.category"), 128), "severity": fields.get("ids.severity"),
                              "action": _text(fields.get("ids.action"), 16),
                              "mitre_technique": _text(fields.get("ids.mitre_technique"), 16),
                              "mitre_technique_name": _text(fields.get("ids.mitre_technique_name"), 128),
                              "mitre_tactic": _text(fields.get("ids.mitre_tactic"), 64)}
        if fields.get("url.full") or fields.get("user_agent.original"):
            network["http"] = {"method": _text(fields.get("http.request.method"), 16), "url": _text(fields.get("url.full"), 1024),
                               "status": fields.get("http.response.status_code"),
                               "user_agent": _text(fields.get("user_agent.original"), 512)}
        if fields.get("tls.sni") or fields.get("tls.version"):
            network["tls"] = {"server_name": _text(fields.get("tls.sni"), 253), "version": _text(fields.get("tls.version"), 32)}
        if fields.get("scan.kind"):
            network["scan"] = {"kind": _text(fields.get("scan.kind"), 32), "ports": fields.get("scan.ports_probed"),
                               "hosts": fields.get("scan.hosts_probed"), "targets": _text(fields.get("scan.target_hosts"), 512),
                               "answered": _text(fields.get("scan.answered_ports"), 256),
                               "sample_ports": _text(fields.get("scan.sample_ports"), 256),
                               "seconds": fields.get("scan.duration_seconds")}

    # --- what else happened
    low, high = moment - timedelta(minutes=TIMELINE_MINUTES), moment + timedelta(minutes=TIMELINE_MINUTES)
    timeline = sorted(
        [{"event_id": e["event_id"], "time": e["time"], "summary": e["payload"].get("summary"),
          "outcome": e["payload"].get("outcome"), "user": e["keys"]["user"], "ip": e["keys"]["ip"],
          "this_event": e["event_id"] == event_id}
         for e in recent if related(e) and (w := _when(e["time"])) is not None and low <= w <= high],
        key=lambda item: item["time"])[:50]

    alerts = None
    if "alerts:read" in permissions:
        by_id = {e["event_id"]: e for e in recent}
        alerts = []
        for alert in connection.execute(
                """SELECT alert_id,rule_id,severity,status,detected_at,rationale_json,event_id
                   FROM detection_alerts WHERE tenant_id=? AND detected_at>=?
                   ORDER BY detected_at DESC LIMIT 500""", (tenant_id, since)).fetchall():
            other = by_id.get(alert["event_id"])
            if other is None or not related(other):
                continue
            title = json.loads(alert["rationale_json"] or "{}").get("title")
            alerts.append({"alert_id": alert["alert_id"], "rule_id": alert["rule_id"], "title": title,
                           "severity": alert["severity"], "status": alert["status"],
                           "detected_at": alert["detected_at"], "same_event": alert["event_id"] == event_id})
            if len(alerts) == 20:
                break

    return {"event": {"event_id": event_id, "time": event["time"], "summary": payload.get("summary"),
                      "product": row["source_product"], "source_instance": row["source_instance_id"]},
            "who": who, "source": source, "destination": destination, "host": host, "how": how,
            "process": process, "network": network, "timeline": timeline, "related_alerts": alerts,
            "limits": {"timeline_minutes": TIMELINE_MINUTES, "recent_hours": RECENT_HOURS,
                       "history_events_scanned": len(older)}}


def event_context(*, principal, event_id, request_id, source_ip):
    if "events:read" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    try:
        with get_database_backend().transaction() as connection:
            result = build_context(connection, principal=principal, event_id=event_id)
            append_event_audit(connection, tenant_id=principal.tenant_id, actor_type="user",
                               actor_id=principal.user_id, action="context.event.viewed",
                               resource_type="security_event", resource_id=event_id,
                               request_id=request_id, source_ip=source_ip)
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Context unavailable") from exc
    return result


def alert_context(*, principal, alert_id, request_id, source_ip):
    if not {"events:read", "alerts:read"}.issubset(principal.permissions):
        raise EventServiceError(403, "Insufficient permission")
    try:
        with get_database_backend().transaction() as connection:
            row = connection.execute("SELECT event_id FROM detection_alerts WHERE tenant_id=? AND alert_id=?",
                                     (principal.tenant_id, alert_id)).fetchone()
            if row is None:
                raise EventServiceError(404, "Alert not found")
            result = build_context(connection, principal=principal, event_id=row["event_id"])
            append_event_audit(connection, tenant_id=principal.tenant_id, actor_type="user",
                               actor_id=principal.user_id, action="context.alert.viewed",
                               resource_type="detection_alert", resource_id=alert_id,
                               request_id=request_id, source_ip=source_ip)
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Context unavailable") from exc
    return {**result, "alert_id": alert_id}

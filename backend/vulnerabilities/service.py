"""Tenant-scoped vulnerability management: scan import, KEV sync, findings, asset risk.

Each function checks the permission first, reads and writes only the principal's
tenant, and records an audit event for every change. Reports are parsed and
validated (parsing.py) before any database work; downloads happen outside
database transactions.
"""
from __future__ import annotations

import sqlite3
import uuid

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError
from backend.vulnerabilities import kev
from backend.vulnerabilities.parsing import (
    SEVERITIES,
    ReportError,
    asset_score,
    finding_score,
    parse_trivy,
)

_FINDING_COLUMNS = ("f.finding_id,f.asset_id,a.name AS asset_name,f.scanner,f.cve_id,f.package,"
                    "f.installed_version,f.fixed_version,f.severity,f.cvss,f.title,f.status,"
                    "f.first_seen,f.last_seen,f.fixed_at,"
                    "CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END AS kev")
_FROM = """FROM vulnerability_findings f
           JOIN assets a ON a.tenant_id=f.tenant_id AND a.id=f.asset_id
           LEFT JOIN kev_catalog k ON k.tenant_id=f.tenant_id AND k.cve_id=f.cve_id"""


def _require(principal, permission):
    if permission not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")


def _store_unavailable(exc):
    return EventServiceError(503, "Vulnerability store unavailable")


def _record_run(connection, principal, *, kind, asset_id, scanner, started, status,
                total=0, opened=0, fixed=0, rejected=0, error=None):
    run_id = "vsr_" + uuid.uuid4().hex
    connection.execute(
        """INSERT INTO vulnerability_scan_runs
             (tenant_id,run_id,kind,asset_id,scanner,actor_id,started_at,finished_at,status,
              total,opened,fixed,rejected,error)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (principal.tenant_id, run_id, kind, asset_id, scanner, principal.user_id,
         utc_text(started), utc_text(utc_now()), status, total, opened, fixed, rejected, error))
    return run_id


def import_scan(*, principal, asset_id, scanner, report, request_id, source_ip):
    """Store a scanner report for one asset; findings missing from it become 'fixed'."""
    _require(principal, "vulnerabilities:manage")
    try:
        findings, rejected = parse_trivy(report)
    except ReportError as exc:
        raise EventServiceError(422, str(exc)) from exc
    started = utc_now()
    now = utc_text(started)
    try:
        with get_database_backend().transaction() as connection:
            asset = connection.execute(
                "SELECT id FROM assets WHERE tenant_id=? AND id=?",
                (principal.tenant_id, asset_id)).fetchone()
            if asset is None:
                raise EventServiceError(404, "Asset not found")
            before = {row["cve_id"] + "\x00" + row["package"] for row in connection.execute(
                """SELECT cve_id,package FROM vulnerability_findings
                   WHERE tenant_id=? AND asset_id=? AND scanner=? AND status='open'""",
                (principal.tenant_id, asset_id, scanner)).fetchall()}
            for item in findings:
                connection.execute(
                    """INSERT INTO vulnerability_findings
                         (tenant_id,finding_id,asset_id,scanner,cve_id,package,installed_version,
                          fixed_version,severity,cvss,title,status,first_seen,last_seen,fixed_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,'open',?,?,NULL)
                       ON CONFLICT(tenant_id,asset_id,scanner,cve_id,package) DO UPDATE SET
                         installed_version=excluded.installed_version,
                         fixed_version=excluded.fixed_version, severity=excluded.severity,
                         cvss=excluded.cvss, title=excluded.title, status='open',
                         last_seen=excluded.last_seen, fixed_at=NULL""",
                    (principal.tenant_id, "vul_" + uuid.uuid4().hex, asset_id, scanner,
                     item["cve_id"], item["package"], item["installed_version"],
                     item["fixed_version"], item["severity"], item["cvss"], item["title"],
                     now, now))
            reported = {item["cve_id"] + "\x00" + item["package"] for item in findings}
            closed = connection.execute(
                """UPDATE vulnerability_findings SET status='fixed', fixed_at=?
                   WHERE tenant_id=? AND asset_id=? AND scanner=? AND status='open' AND last_seen<>?""",
                (now, principal.tenant_id, asset_id, scanner, now)).rowcount
            opened = len(reported - before)
            run_id = _record_run(connection, principal, kind="scan", asset_id=asset_id, scanner=scanner,
                                 started=started, status="succeeded", total=len(findings),
                                 opened=opened, fixed=closed, rejected=rejected)
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user",
                actor_id=principal.user_id, action="vulnerability.scan.imported",
                resource_type="asset", resource_id=asset_id,
                request_id=request_id, source_ip=source_ip,
                reason=f"run={run_id} scanner={scanner} total={len(findings)} new={opened} "
                       f"fixed={closed} rejected={rejected}",
            )
    except sqlite3.Error as exc:
        raise _store_unavailable(exc) from exc
    return {"run_id": run_id, "asset_id": asset_id, "total": len(findings), "new": opened,
            "fixed": closed, "rejected": rejected}


def sync_kev(*, principal, request_id, source_ip, client=None):
    _require(principal, "vulnerabilities:manage")
    started = utc_now()
    entries, rejected, error = [], 0, None
    try:
        entries, rejected = kev.fetch(client=client)
    except (kev.FeedError, ReportError) as exc:
        error = str(exc)[:300]
    now = utc_text(utc_now())
    try:
        with get_database_backend().transaction() as connection:
            for entry in entries:
                connection.execute(
                    """INSERT INTO kev_catalog
                         (tenant_id,cve_id,vendor_project,product,name,date_added,ransomware_use,synced_at)
                       VALUES(?,?,?,?,?,?,?,?)
                       ON CONFLICT(tenant_id,cve_id) DO UPDATE SET
                         vendor_project=excluded.vendor_project, product=excluded.product,
                         name=excluded.name, date_added=excluded.date_added,
                         ransomware_use=excluded.ransomware_use, synced_at=excluded.synced_at""",
                    (principal.tenant_id, entry["cve_id"], entry["vendor_project"], entry["product"],
                     entry["name"], entry["date_added"], entry["ransomware_use"], now))
            run_id = _record_run(connection, principal, kind="kev_sync", asset_id=None, scanner="cisa_kev",
                                 started=started, status="failed" if error else "succeeded",
                                 total=len(entries), rejected=rejected, error=error)
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user",
                actor_id=principal.user_id, action="vulnerability.kev.synced",
                resource_type="kev_catalog", resource_id="cisa_kev",
                outcome="failure" if error else "success",
                request_id=request_id, source_ip=source_ip,
                reason=f"run={run_id} stored={len(entries)} rejected={rejected}",
            )
    except sqlite3.Error as exc:
        raise _store_unavailable(exc) from exc
    return {"run_id": run_id, "status": "failed" if error else "succeeded",
            "stored": len(entries), "rejected": rejected, "error": error}


def list_findings(*, principal, severity, kev_only, status, asset_id, query, limit, offset):
    _require(principal, "vulnerabilities:read")
    where, params = ["f.tenant_id=?"], [principal.tenant_id]
    if severity:
        where.append("f.severity=?")
        params.append(severity)
    if status:
        where.append("f.status=?")
        params.append(status)
    if asset_id:
        where.append("f.asset_id=?")
        params.append(asset_id)
    if kev_only:
        where.append("k.cve_id IS NOT NULL")
    if query:
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(f.cve_id LIKE ? ESCAPE '\\' OR f.package LIKE ? ESCAPE '\\')")
        params += [f"%{escaped}%", f"%{escaped}%"]
    clause = " WHERE " + " AND ".join(where)
    try:
        with get_database_backend().transaction() as connection:
            total = connection.execute(f"SELECT COUNT(*) {_FROM}{clause}", tuple(params)).fetchone()[0]
            rows = connection.execute(
                f"""SELECT {_FINDING_COLUMNS} {_FROM}{clause}
                    ORDER BY CASE WHEN k.cve_id IS NULL THEN 1 ELSE 0 END,
                             COALESCE(f.cvss,-1) DESC, f.cve_id, f.finding_id LIMIT ? OFFSET ?""",
                (*params, limit, offset)).fetchall()
    except sqlite3.Error as exc:
        raise _store_unavailable(exc) from exc
    return {"items": [{**dict(row), "kev": bool(row["kev"])} for row in rows],
            "total": total, "limit": limit, "offset": offset}


def asset_risk(*, principal, limit):
    """Assets ranked by risk of their open findings (deterministic, see parsing.py)."""
    _require(principal, "vulnerabilities:read")
    try:
        with get_database_backend().transaction() as connection:
            rows = connection.execute(
                f"""SELECT f.asset_id,a.name AS asset_name,a.criticality,f.severity,f.cvss,
                           CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END AS kev
                    {_FROM} WHERE f.tenant_id=? AND f.status='open'""",
                (principal.tenant_id,)).fetchall()
    except sqlite3.Error as exc:
        raise _store_unavailable(exc) from exc
    assets = {}
    for row in rows:
        entry = assets.setdefault(row["asset_id"], {
            "asset_id": row["asset_id"], "asset_name": row["asset_name"],
            "criticality": row["criticality"], "scores": [], "open": 0, "kev": 0,
            "by_severity": dict.fromkeys(SEVERITIES, 0)})
        entry["scores"].append(finding_score(row["cvss"], row["severity"], bool(row["kev"]), row["criticality"]))
        entry["open"] += 1
        entry["kev"] += row["kev"]
        entry["by_severity"][row["severity"]] += 1
    ranked = []
    for entry in assets.values():
        scores = entry.pop("scores")
        ranked.append({**entry, "risk": asset_score(scores)})
    ranked.sort(key=lambda item: (-item["risk"], item["asset_name"], item["asset_id"]))
    return {"assets": ranked[:limit]}


def summary(*, principal):
    _require(principal, "vulnerabilities:read")
    try:
        with get_database_backend().transaction() as connection:
            by_severity = connection.execute(
                f"""SELECT f.severity, COUNT(*) AS n, SUM(CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END) AS kev
                    {_FROM} WHERE f.tenant_id=? AND f.status='open' GROUP BY f.severity""",
                (principal.tenant_id,)).fetchall()
            catalog = connection.execute(
                "SELECT COUNT(*) FROM kev_catalog WHERE tenant_id=?", (principal.tenant_id,)).fetchone()[0]
            runs = connection.execute(
                """SELECT run_id,kind,asset_id,scanner,actor_id,finished_at,status,total,opened,fixed,
                          rejected,error
                   FROM vulnerability_scan_runs WHERE tenant_id=? ORDER BY finished_at DESC, run_id LIMIT 10""",
                (principal.tenant_id,)).fetchall()
    except sqlite3.Error as exc:
        raise _store_unavailable(exc) from exc
    counts = dict.fromkeys(SEVERITIES, 0)
    kev_open = 0
    for row in by_severity:
        counts[row["severity"]] = row["n"]
        kev_open += row["kev"] or 0
    return {"open_by_severity": counts, "open_total": sum(counts.values()), "open_kev": kev_open,
            "kev_catalog_size": catalog, "recent_runs": [dict(row) for row in runs],
            "kev_feed": {"name": kev.KEV_FEED.name, "description": kev.KEV_FEED.description}}

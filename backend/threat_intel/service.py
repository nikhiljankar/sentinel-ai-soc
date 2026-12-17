"""Tenant-scoped threat intelligence: store, import, sync, list, revoke, match.

Every function takes the authenticated principal (or, for matching, a
connection already bound to the event's tenant), checks the permission,
writes only the principal's tenant, and records an audit event. Values are
validated by indicators.normalize() before they reach the database.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import timedelta

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError
from backend.threat_intel import feeds as feed_catalog
from backend.threat_intel.indicators import (
    TYPES,
    IndicatorError,
    clean_source,
    clean_tags,
    indicator_id,
    normalize,
)

DEFAULT_TTL_DAYS = 30
MAX_IMPORT = 5000
MAX_MATCH_LOOKUPS = 32
_COLUMNS = ("indicator_id,indicator_type,value,source,verdict,confidence,tags_json,status,"
            "first_seen,last_seen,expires_at,revoked_by,revoked_at")


def _require(principal, permission):
    if permission not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")


def _row(row):
    data = dict(row)
    data["tags"] = json.loads(data.pop("tags_json") or "[]")
    return data


def _upsert(connection, tenant_id, items, source, now, ttl_days):
    """Insert or refresh indicators. A revoked indicator stays revoked."""
    expires = utc_text(now + timedelta(days=ttl_days))
    seen = utc_text(now)
    stored = 0
    for item in items:
        connection.execute(
            """INSERT INTO threat_indicators
                 (tenant_id,indicator_id,indicator_type,value,source,verdict,confidence,tags_json,
                  status,first_seen,last_seen,expires_at)
               VALUES(?,?,?,?,?,?,?,?,'active',?,?,?)
               ON CONFLICT(tenant_id,indicator_type,value,source) DO UPDATE SET
                 verdict=excluded.verdict, confidence=excluded.confidence,
                 tags_json=excluded.tags_json, last_seen=excluded.last_seen,
                 expires_at=excluded.expires_at""",
            (tenant_id, indicator_id(tenant_id, item["type"], item["value"], source),
             item["type"], item["value"], source, item["verdict"], int(item["confidence"]),
             json.dumps(clean_tags(item.get("tags")), separators=(",", ":")),
             seen, seen, expires),
        )
        stored += 1
    return stored


def validate_items(raw_items):
    """Normalize submitted indicators; return (valid, rejected_count)."""
    valid, rejected, seen = [], 0, set()
    for raw in raw_items:
        try:
            value = normalize(raw["type"], raw["value"])
        except (IndicatorError, KeyError, TypeError):
            rejected += 1
            continue
        key = (raw["type"], value)
        if key in seen:
            continue
        seen.add(key)
        valid.append({"type": raw["type"], "value": value,
                      "verdict": raw.get("verdict", "malicious"),
                      "confidence": raw.get("confidence", 70), "tags": raw.get("tags") or []})
    return valid, rejected


_MISP_TYPES = {
    "ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain",
    "url": "url", "sha256": "sha256", "sha1": "sha1", "md5": "md5",
}


def misp_items(event):
    """Indicators from a MISP event export ({"Event": {...}} or the inner event)."""
    event = event.get("Event", event) if isinstance(event, dict) else {}
    attributes = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        attributes.extend(obj.get("Attribute") or [] if isinstance(obj, dict) else [])
    tags = [t.get("name") for t in event.get("Tag") or [] if isinstance(t, dict)]
    items, skipped = [], 0
    for attribute in attributes[: MAX_IMPORT * 2]:
        if not isinstance(attribute, dict):
            skipped += 1
            continue
        kind = _MISP_TYPES.get(attribute.get("type"))
        if kind is None or attribute.get("to_ids") is False:
            skipped += 1
            continue
        items.append({"type": kind, "value": attribute.get("value"), "verdict": "malicious",
                      "confidence": 75, "tags": tags})
    return items, skipped


def import_indicators(*, principal, source, items, ttl_days, request_id, source_ip):
    _require(principal, "threat_intel:manage")
    try:
        source = clean_source(source)
    except IndicatorError as exc:
        raise EventServiceError(422, str(exc)) from exc
    if source.startswith("feed:"):
        raise EventServiceError(422, "source names starting with 'feed:' are reserved")
    valid, rejected = validate_items(items)
    if len(valid) > MAX_IMPORT:
        raise EventServiceError(413, f"at most {MAX_IMPORT} indicators per import")
    try:
        with get_database_backend().transaction() as connection:
            stored = _upsert(connection, principal.tenant_id, valid, source, utc_now(), ttl_days)
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user",
                actor_id=principal.user_id, action="threat_intel.indicators.imported",
                resource_type="threat_indicator_source", resource_id=source,
                request_id=request_id, source_ip=source_ip,
                reason=f"stored={stored} rejected={rejected}",
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Threat intelligence store unavailable") from exc
    return {"source": source, "stored": stored, "rejected": rejected}


def sync_feed(*, principal, feed_id, request_id, source_ip, client=None):
    _require(principal, "threat_intel:manage")
    feed = feed_catalog.FEEDS.get(feed_id)
    if feed is None:
        raise EventServiceError(404, "Unknown feed")
    started = utc_now()
    fetched = stored = rejected = 0
    error = None
    try:
        body = feed_catalog.download(feed, client=client)
        items, rejected = feed_catalog.parse(feed, body)
        fetched = len(items) + rejected
    except feed_catalog.FeedError as exc:
        items, error = [], str(exc)[:300]
    run_id = "tfr_" + uuid.uuid4().hex
    try:
        with get_database_backend().transaction() as connection:
            if error is None:
                stored = _upsert(connection, principal.tenant_id, items, "feed:" + feed_id,
                                 utc_now(), DEFAULT_TTL_DAYS)
            connection.execute(
                """INSERT INTO threat_feed_runs
                     (tenant_id,run_id,feed_id,actor_id,started_at,finished_at,status,
                      fetched,stored,rejected,error)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (principal.tenant_id, run_id, feed_id, principal.user_id, utc_text(started),
                 utc_text(utc_now()), "failed" if error else "succeeded",
                 fetched, stored, rejected, error),
            )
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user",
                actor_id=principal.user_id, action="threat_intel.feed.synced",
                resource_type="threat_feed", resource_id=feed_id,
                outcome="failure" if error else "success",
                request_id=request_id, source_ip=source_ip,
                reason=f"run={run_id} stored={stored} rejected={rejected}",
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Threat intelligence store unavailable") from exc
    return {"run_id": run_id, "feed_id": feed_id, "status": "failed" if error else "succeeded",
            "fetched": fetched, "stored": stored, "rejected": rejected, "error": error}


def list_indicators(*, principal, indicator_type, query, status, limit, offset):
    _require(principal, "threat_intel:read")
    sql = f"SELECT {_COLUMNS} FROM threat_indicators WHERE tenant_id=?"
    params = [principal.tenant_id]
    if indicator_type:
        sql += " AND indicator_type=?"
        params.append(indicator_type)
    if status:
        sql += " AND status=?"
        params.append(status)
    if query:
        sql += " AND value LIKE ? ESCAPE '\\'"
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        params.append(f"%{escaped}%")
    try:
        with get_database_backend().transaction() as connection:
            total = connection.execute(
                "SELECT COUNT(*) FROM (" + sql + ") counted", tuple(params)).fetchone()[0]
            rows = connection.execute(sql + " ORDER BY last_seen DESC, indicator_id LIMIT ? OFFSET ?",
                                      (*params, limit, offset)).fetchall()
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Threat intelligence store unavailable") from exc
    return {"items": [_row(row) for row in rows], "total": total, "limit": limit, "offset": offset}


def summary(*, principal):
    _require(principal, "threat_intel:read")
    now = utc_text(utc_now())
    try:
        with get_database_backend().transaction() as connection:
            counts = connection.execute(
                """SELECT indicator_type, source, COUNT(*) AS n FROM threat_indicators
                   WHERE tenant_id=? AND status='active' AND expires_at>?
                   GROUP BY indicator_type, source ORDER BY indicator_type, source""",
                (principal.tenant_id, now)).fetchall()
            runs = connection.execute(
                """SELECT run_id,feed_id,actor_id,started_at,finished_at,status,fetched,stored,
                          rejected,error
                   FROM threat_feed_runs WHERE tenant_id=? ORDER BY finished_at DESC LIMIT 10""",
                (principal.tenant_id,)).fetchall()
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Threat intelligence store unavailable") from exc
    return {
        "active": [dict(row) for row in counts],
        "recent_runs": [dict(row) for row in runs],
        "feeds": [{"feed_id": f.feed_id, "name": f.name, "description": f.description,
                   "indicator_types": list(f.indicator_types)} for f in feed_catalog.FEEDS.values()],
    }


def revoke_indicator(*, principal, indicator_id_value, reason, request_id, source_ip):
    _require(principal, "threat_intel:manage")
    now = utc_text(utc_now())
    try:
        with get_database_backend().transaction() as connection:
            cursor = connection.execute(
                """UPDATE threat_indicators SET status='revoked', revoked_by=?, revoked_at=?
                   WHERE tenant_id=? AND indicator_id=? AND status='active'""",
                (principal.user_id, now, principal.tenant_id, indicator_id_value))
            changed = cursor.rowcount == 1
            append_event_audit(
                connection, tenant_id=principal.tenant_id, actor_type="user",
                actor_id=principal.user_id, action="threat_intel.indicator.revoked",
                resource_type="threat_indicator", resource_id=indicator_id_value,
                outcome="success" if changed else "denied",
                request_id=request_id, source_ip=source_ip, reason=reason[:200],
            )
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Threat intelligence store unavailable") from exc
    if not changed:
        raise EventServiceError(404, "Active indicator not found")
    return {"indicator_id": indicator_id_value, "status": "revoked", "revoked_at": now}


def match_observables(connection, tenant_id, observables, now_text):
    """Active, unexpired indicators equal to any (type, value) observable.

    Runs inside the caller's transaction (detection), already bound to tenant_id.
    """
    pairs = [(t, v) for t, v in observables if t in TYPES][:MAX_MATCH_LOOKUPS]
    if not pairs:
        return []
    clause = " OR ".join("(indicator_type=? AND value=?)" for _ in pairs)
    params = [tenant_id, now_text] + [x for pair in pairs for x in pair]
    rows = connection.execute(
        f"""SELECT indicator_id,indicator_type,value,source,verdict,confidence
            FROM threat_indicators
            WHERE tenant_id=? AND status='active' AND expires_at>? AND ({clause})
            ORDER BY confidence DESC, indicator_id LIMIT 16""",
        tuple(params)).fetchall()
    return [dict(row) for row in rows]

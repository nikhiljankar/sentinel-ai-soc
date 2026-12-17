"""HTTP endpoints for per-tenant detection tuning (H2b part A).

Reading needs alerts:read; changing needs detections:tune. Every change carries a reason,
is versioned (optimistic revision check) and audited; settings history is append-only.
Weakening a high/critical rule (disable, below medium, threshold above 4x) creates a
request that a DIFFERENT person with detections:tune must approve within 24 h (the
database also rejects self-approval). Exceptions always expire (max 90 days) and IP
ranges are limited to /16 (/48). Backtest replays a proposed change over stored events.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from backend.database.connection import get_database_backend
from backend.detections import tuning
from backend.detections.behavior import BEHAVIOR_RULES
from backend.detections.rules import DEFAULT_GROUPING, SEVERITIES, all_rules
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError
from backend.identity.auth import Principal, require_permission

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/detection-tuning", tags=["detection tuning"])
_RULE = r"^drl_[a-z0-9_]{3,64}$"
_PROTECTED = ("high", "critical")
Severity = Literal["info", "low", "medium", "high", "critical"]


class SettingChange(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    enabled: bool = True
    severity: Severity | None = None
    threshold: int | None = Field(default=None, ge=2, le=1000)
    window_seconds: int | None = Field(default=None, ge=60, le=86400)
    suppress_fields: list[str] = Field(default_factory=list, max_length=4)
    suppress_window_seconds: int | None = Field(default=None, ge=60, le=86400)
    reason: str = Field(min_length=10, max_length=500)
    revision: int = Field(ge=0, le=2_147_483_647, description="current revision; 0 when never tuned")


class ExceptionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    rule_id: str = Field(pattern=r"^(\*|drl_[a-z0-9_]{3,64})$")
    field: str = Field(min_length=1, max_length=64)
    match_type: Literal["eq", "cidr"] = "eq"
    value: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=10, max_length=500)
    expires_in_days: int = Field(ge=1, le=tuning.MAX_EXCEPTION_DAYS)


class Revoke(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=10, max_length=500)


def _catalog():
    specs = {rule.rule_id: spec for rule, spec in BEHAVIOR_RULES}
    return {rule.rule_id: (rule, specs.get(rule.rule_id)) for rule in all_rules()}


def _context(tenant_id, request, principal):
    if principal.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Tenant not found")
    request_id = request.headers.get("X-Request-ID")
    if not request_id or len(request_id) > 200 or any(ord(char) < 32 for char in request_id):
        request_id = "req_" + uuid.uuid4().hex
    return request_id, request.client.host if request.client else None


def _run(function):
    try:
        return function()
    except EventServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="The change conflicts with another change; reload") from exc
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Tuning store unavailable") from exc


def _setting_dict(row):
    if row is None:
        return None
    data = dict(row)
    data["enabled"] = bool(data["enabled"])
    data["suppress_fields"] = json.loads(data["suppress_fields"] or "[]")
    return data


@router.get("/rules")
def list_rules(tenant_id: str, request: Request,
               principal: Principal = Depends(require_permission("alerts:read"))):
    _context(tenant_id, request, principal)

    def work():
        with get_database_backend().transaction() as connection:
            settings = {row["rule_id"]: _setting_dict(row) for row in connection.execute(
                "SELECT * FROM detection_rule_settings WHERE tenant_id=?", (principal.tenant_id,)).fetchall()}
            counts = {row["rule_id"]: row["n"] for row in connection.execute(
                """SELECT rule_id, COUNT(*) AS n FROM detection_exceptions
                   WHERE tenant_id=? AND revoked_at IS NULL AND expires_at>? GROUP BY rule_id""",
                (principal.tenant_id, utc_text(utc_now()))).fetchall()}
        rules = []
        for rule_id, (rule, spec) in sorted(_catalog().items()):
            setting = settings.get(rule_id)
            rules.append({
                "rule_id": rule_id, "title": rule.title, "description": rule.description,
                "default_severity": rule.alert_severity, "mitre": list(getattr(rule, "mitre", ())),
                "origin": getattr(rule, "origin", "") or None,
                "protected": rule.alert_severity in _PROTECTED,
                "behavior": {"kind": spec.kind, "threshold": spec.threshold, "window_seconds": spec.window_seconds,
                             "tunable": spec.kind in tuning.THRESHOLD_KINDS} if spec else None,
                "setting": setting,
                "effective": {"enabled": setting["enabled"] if setting else True,
                              "severity": (setting or {}).get("severity") or rule.alert_severity},
                "active_exceptions": counts.get(rule_id, 0),
                "default_grouping": ({"fields": list(DEFAULT_GROUPING[rule_id][0]), "window_seconds": DEFAULT_GROUPING[rule_id][1]}
                                     if rule_id in DEFAULT_GROUPING else None),
            })
        return {"rules": rules, "all_rule_exceptions": counts.get("*", 0),
                "tunable_fields": list(tuning.TUNABLE_FIELDS), "severities": list(SEVERITIES)}
    return _run(work)


def _needs_approval(rule, spec, setting):
    """Changes that weaken a high/critical rule need a second person (returns the reason or None)."""
    if rule.alert_severity not in _PROTECTED:
        return None
    if not setting.enabled:
        return f"disabling a {rule.alert_severity} rule"
    if setting.severity and SEVERITIES.index(setting.severity) < SEVERITIES.index("medium"):
        return f"lowering a {rule.alert_severity} rule below medium"
    if setting.threshold and spec and setting.threshold > spec.threshold * 4:
        return f"raising the threshold above {spec.threshold * 4}"
    return None


def _apply(connection, *, tenant_id, actor_id, rule_id, setting, reason, base_revision, request_id, source_ip,
           approved_by=None):
    now = utc_text(utc_now())
    current = _setting_dict(connection.execute(
        "SELECT * FROM detection_rule_settings WHERE tenant_id=? AND rule_id=?", (tenant_id, rule_id)).fetchone())
    current_revision = current["revision"] if current else 0
    if base_revision != current_revision:
        raise EventServiceError(409, f"Rule was changed meanwhile (revision {current_revision}); reload")
    revision = current_revision + 1
    values = (int(setting.enabled), setting.severity, setting.threshold, setting.window_seconds,
              json.dumps(list(setting.suppress_fields)) if setting.suppress_fields else None,
              setting.suppress_window_seconds, revision, actor_id, now, reason)
    if current is None:
        connection.execute(
            """INSERT INTO detection_rule_settings
                 (tenant_id,rule_id,enabled,severity,threshold,window_seconds,suppress_fields,
                  suppress_window_seconds,revision,updated_by,updated_at,reason)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", (tenant_id, rule_id, *values))
    else:
        connection.execute(
            """UPDATE detection_rule_settings SET enabled=?,severity=?,threshold=?,window_seconds=?,
                 suppress_fields=?,suppress_window_seconds=?,revision=?,updated_by=?,updated_at=?,reason=?
               WHERE tenant_id=? AND rule_id=? AND revision=?""",
            (*values, tenant_id, rule_id, current_revision))
    after = {"enabled": setting.enabled, "severity": setting.severity, "threshold": setting.threshold,
             "window_seconds": setting.window_seconds, "suppress_fields": list(setting.suppress_fields),
             "suppress_window_seconds": setting.suppress_window_seconds}
    before = {k: current[k] for k in after} if current else None
    recorded = {**after, **({"approved_by": approved_by} if approved_by else {})}
    connection.execute(
        """INSERT INTO detection_rule_setting_history
             (tenant_id,change_id,rule_id,revision,before_json,after_json,changed_by,changed_at,reason)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (tenant_id, "dtc_" + uuid.uuid4().hex, rule_id, revision,
         json.dumps(before, sort_keys=True) if before else None, json.dumps(recorded, sort_keys=True),
         actor_id, now, reason))
    append_event_audit(connection, tenant_id=tenant_id, actor_type="user", actor_id=approved_by or actor_id,
                       action="detection.tuning.updated", resource_type="detection_rule", resource_id=rule_id,
                       request_id=request_id, source_ip=source_ip,
                       reason=f"revision={revision} enabled={setting.enabled} severity={setting.severity}"
                              + (f" requested_by={actor_id} approved_by={approved_by}" if approved_by else ""))
    return {"rule_id": rule_id, "revision": revision, "status": "applied", **after}


@router.put("/rules/{rule_id}")
def update_rule(tenant_id: str, payload: SettingChange, request: Request, response: Response,
                rule_id: str = Path(pattern=_RULE),
                principal: Principal = Depends(require_permission("detections:tune"))):
    request_id, source_ip = _context(tenant_id, request, principal)
    entry = _catalog().get(rule_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule, spec = entry
    change = payload.model_dump()
    try:
        setting = tuning.validate_setting(rule, spec, change)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    why = _needs_approval(rule, spec, setting)

    def work():
        with get_database_backend().transaction() as connection:
            if why is None:
                return _apply(connection, tenant_id=principal.tenant_id, actor_id=principal.user_id,
                              rule_id=rule_id, setting=setting, reason=payload.reason,
                              base_revision=payload.revision, request_id=request_id, source_ip=source_ip)
            current = connection.execute(
                "SELECT revision FROM detection_rule_settings WHERE tenant_id=? AND rule_id=?",
                (principal.tenant_id, rule_id)).fetchone()
            if payload.revision != (current["revision"] if current else 0):
                raise EventServiceError(409, "Rule was changed meanwhile; reload")
            now = utc_now()
            request_row = "dtr_" + uuid.uuid4().hex
            stored = {k: change[k] for k in ("enabled", "severity", "threshold", "window_seconds",
                                             "suppress_fields", "suppress_window_seconds")}
            connection.execute(
                """INSERT INTO detection_tuning_requests
                     (tenant_id,request_id,rule_id,change_json,reason,base_revision,requested_by,requested_at,
                      expires_at,status)
                   VALUES(?,?,?,?,?,?,?,?,?,'pending')""",
                (principal.tenant_id, request_row, rule_id, json.dumps(stored, sort_keys=True), payload.reason,
                 payload.revision, principal.user_id, utc_text(now), utc_text(now + timedelta(hours=24))))
            append_event_audit(connection, tenant_id=principal.tenant_id, actor_type="user",
                               actor_id=principal.user_id, action="detection.tuning.requested",
                               resource_type="detection_rule", resource_id=rule_id,
                               request_id=request_id, source_ip=source_ip, reason=f"request={request_row}: {why}")
            response.status_code = 202
            return {"rule_id": rule_id, "status": "pending_approval", "request_id": request_row,
                    "needs_approval_because": why}
    return _run(work)


@router.get("/rules/{rule_id}/history")
def rule_history(tenant_id: str, request: Request, rule_id: str = Path(pattern=_RULE),
                 principal: Principal = Depends(require_permission("alerts:read"))):
    _context(tenant_id, request, principal)

    def work():
        with get_database_backend().transaction() as connection:
            rows = connection.execute(
                """SELECT revision,before_json,after_json,changed_by,changed_at,reason
                   FROM detection_rule_setting_history WHERE tenant_id=? AND rule_id=?
                   ORDER BY revision DESC LIMIT 100""", (principal.tenant_id, rule_id)).fetchall()
        return {"history": [{**dict(row), "before": json.loads(row["before_json"]) if row["before_json"] else None,
                             "after": json.loads(row["after_json"])} for row in rows]}
    return _run(work)


@router.get("/exceptions")
def list_exceptions(tenant_id: str, request: Request, include_inactive: bool = Query(default=False),
                    principal: Principal = Depends(require_permission("alerts:read"))):
    _context(tenant_id, request, principal)

    def work():
        now = utc_text(utc_now())
        sql = "SELECT * FROM detection_exceptions WHERE tenant_id=?"
        params = [principal.tenant_id]
        if not include_inactive:
            sql += " AND revoked_at IS NULL AND expires_at>?"
            params.append(now)
        with get_database_backend().transaction() as connection:
            rows = connection.execute(sql + " ORDER BY created_at DESC LIMIT 500", tuple(params)).fetchall()
        return {"exceptions": [{**dict(row), "active": row["revoked_at"] is None and row["expires_at"] > now}
                               for row in rows]}
    return _run(work)


@router.post("/exceptions", status_code=201)
def create_exception(tenant_id: str, payload: ExceptionCreate, request: Request,
                     principal: Principal = Depends(require_permission("detections:tune"))):
    request_id, source_ip = _context(tenant_id, request, principal)
    if payload.rule_id != "*" and payload.rule_id not in _catalog():
        raise HTTPException(status_code=404, detail="Rule not found")
    if payload.rule_id == "*" and payload.match_type != "eq":
        raise HTTPException(status_code=422, detail="exceptions for all rules must match one exact value")
    try:
        value = tuning.validate_exception(payload.field, payload.match_type, payload.value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid exception: {exc}") from exc

    def work():
        now = utc_now()
        exception_id = "dex_" + uuid.uuid4().hex
        expires = utc_text(now + timedelta(days=payload.expires_in_days))
        with get_database_backend().transaction() as connection:
            connection.execute(
                """INSERT INTO detection_exceptions
                     (tenant_id,exception_id,rule_id,field,match_type,value,reason,created_by,created_at,expires_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (principal.tenant_id, exception_id, payload.rule_id, payload.field, payload.match_type, value,
                 payload.reason, principal.user_id, utc_text(now), expires))
            append_event_audit(connection, tenant_id=principal.tenant_id, actor_type="user",
                               actor_id=principal.user_id, action="detection.exception.created",
                               resource_type="detection_exception", resource_id=exception_id,
                               request_id=request_id, source_ip=source_ip,
                               reason=f"rule={payload.rule_id} {payload.field} {payload.match_type} {value} until {expires}")
        return {"exception_id": exception_id, "rule_id": payload.rule_id, "field": payload.field,
                "match_type": payload.match_type, "value": value, "expires_at": expires}
    return _run(work)


@router.post("/exceptions/{exception_id}/revoke")
def revoke_exception(tenant_id: str, payload: Revoke, request: Request,
                     exception_id: str = Path(pattern=r"^dex_[0-9a-f]{32}$"),
                     principal: Principal = Depends(require_permission("detections:tune"))):
    request_id, source_ip = _context(tenant_id, request, principal)

    def work():
        now = utc_text(utc_now())
        with get_database_backend().transaction() as connection:
            changed = connection.execute(
                """UPDATE detection_exceptions SET revoked_by=?, revoked_at=?
                   WHERE tenant_id=? AND exception_id=? AND revoked_at IS NULL""",
                (principal.user_id, now, principal.tenant_id, exception_id)).rowcount
            append_event_audit(connection, tenant_id=principal.tenant_id, actor_type="user",
                               actor_id=principal.user_id, action="detection.exception.revoked",
                               resource_type="detection_exception", resource_id=exception_id,
                               outcome="success" if changed else "denied",
                               request_id=request_id, source_ip=source_ip, reason=payload.reason[:200])
        if not changed:
            raise EventServiceError(404, "Active exception not found")
        return {"exception_id": exception_id, "revoked_at": now}
    return _run(work)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=10, max_length=500)


class BacktestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    severity: Severity | None = None
    threshold: int | None = Field(default=None, ge=2, le=1000)
    window_seconds: int | None = Field(default=None, ge=60, le=86400)
    suppress_fields: list[str] = Field(default_factory=list, max_length=4)
    suppress_window_seconds: int | None = Field(default=None, ge=60, le=86400)
    days: int = Field(default=7, ge=1, le=7)


@router.get("/requests")
def list_requests(tenant_id: str, request: Request,
                  status: Literal["pending", "approved", "rejected"] | None = Query(default="pending"),
                  principal: Principal = Depends(require_permission("alerts:read"))):
    _context(tenant_id, request, principal)

    def work():
        now = utc_text(utc_now())
        sql, params = "SELECT * FROM detection_tuning_requests WHERE tenant_id=?", [principal.tenant_id]
        if status:
            sql += " AND status=?"
            params.append(status)
        with get_database_backend().transaction() as connection:
            rows = connection.execute(sql + " ORDER BY requested_at DESC LIMIT 200", tuple(params)).fetchall()
        return {"requests": [{**{k: row[k] for k in row.keys() if k != "change_json"},  # noqa: SIM118 - sqlite rows iterate values
                              "change": json.loads(row["change_json"]),
                              "expired": row["status"] == "pending" and row["expires_at"] <= now,
                              "you_requested": row["requested_by"] == principal.user_id} for row in rows]}
    return _run(work)


def _decide(tenant_id, request_id_value, payload, request, principal, approve):
    request_id, source_ip = _context(tenant_id, request, principal)

    def work():
        now = utc_text(utc_now())
        with get_database_backend().transaction() as connection:
            row = connection.execute(
                "SELECT * FROM detection_tuning_requests WHERE tenant_id=? AND request_id=?",
                (principal.tenant_id, request_id_value)).fetchone()
            if row is None or row["status"] != "pending":
                raise EventServiceError(404, "Pending request not found")
            if row["requested_by"] == principal.user_id:
                raise EventServiceError(403, "A different person must decide on this request")
            if row["expires_at"] <= now:
                raise EventServiceError(409, "Request expired; ask for a new one")
            result = None
            if approve:
                entry = _catalog().get(row["rule_id"])
                if entry is None:
                    raise EventServiceError(404, "Rule not found")
                rule, spec = entry
                setting = tuning.validate_setting(rule, spec, json.loads(row["change_json"]))
                result = _apply(connection, tenant_id=principal.tenant_id, actor_id=row["requested_by"],
                                rule_id=row["rule_id"], setting=setting, reason=row["reason"],
                                base_revision=row["base_revision"], request_id=request_id, source_ip=source_ip,
                                approved_by=principal.user_id)
            connection.execute(
                """UPDATE detection_tuning_requests SET status=?, decided_by=?, decided_at=?, decision_reason=?
                   WHERE tenant_id=? AND request_id=? AND status='pending'""",
                ("approved" if approve else "rejected", principal.user_id, now, payload.reason,
                 principal.tenant_id, request_id_value))
            append_event_audit(connection, tenant_id=principal.tenant_id, actor_type="user",
                               actor_id=principal.user_id,
                               action="detection.tuning.approved" if approve else "detection.tuning.rejected",
                               resource_type="detection_tuning_request", resource_id=request_id_value,
                               request_id=request_id, source_ip=source_ip, reason=payload.reason[:200])
        return {"request_id": request_id_value, "status": "approved" if approve else "rejected",
                **({"applied": result} if result else {})}
    return _run(work)


@router.post("/requests/{request_id}/approve")
def approve_request(tenant_id: str, payload: Decision, request: Request,
                    request_id: str = Path(pattern=r"^dtr_[0-9a-f]{32}$"),
                    principal: Principal = Depends(require_permission("detections:tune"))):
    return _decide(tenant_id, request_id, payload, request, principal, approve=True)


@router.post("/requests/{request_id}/reject")
def reject_request(tenant_id: str, payload: Decision, request: Request,
                   request_id: str = Path(pattern=r"^dtr_[0-9a-f]{32}$"),
                   principal: Principal = Depends(require_permission("detections:tune"))):
    return _decide(tenant_id, request_id, payload, request, principal, approve=False)


@router.post("/rules/{rule_id}/backtest")
def backtest_rule(tenant_id: str, payload: BacktestRequest, request: Request, rule_id: str = Path(pattern=_RULE),
                  principal: Principal = Depends(require_permission("detections:tune"))):
    _context(tenant_id, request, principal)
    entry = _catalog().get(rule_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule, spec = entry
    from backend.detections.sequence import SEQUENCE_RULES
    if any(rule_id == story.rule_id for story in SEQUENCE_RULES):
        raise HTTPException(status_code=422, detail="Backtest is not available for attack-story rules: they join "
                                                    "alerts across collectors, not single events")
    change = payload.model_dump()
    try:
        proposed = tuning.validate_setting(rule, spec, change)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    from backend.detections import backtest

    def work():
        now = utc_now()
        with get_database_backend().transaction() as connection:
            current = tuning.load(connection, principal.tenant_id, utc_text(now))
            return backtest.run(connection, tenant_id=principal.tenant_id, rule_id=rule_id, current=current,
                                proposed=proposed, days=payload.days, now=now)
    return _run(work)

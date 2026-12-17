"""Server-side evaluation of optional features."""

import os
import sqlite3
from enum import Enum
from types import MappingProxyType

from backend.database.connection import get_database_backend
from backend.events.audit import append_event_audit
from backend.events.contracts import utc_now, utc_text
from backend.events.errors import EventServiceError


class Feature(str, Enum):
    OPERATIONAL_USAGE = "operational_usage"


DEFAULTS = MappingProxyType({Feature.OPERATIONAL_USAGE: False})


def _emergency_disabled():
    # Only the documented off value permits evaluation. Invalid settings fail closed.
    return os.environ.get("SENTINEL_OPTIONAL_FEATURES_DISABLED", "0") != "0"


def _latest(connection, tenant_id, feature):
    return connection.execute(
        """SELECT revision,enabled FROM tenant_feature_revisions
           WHERE tenant_id=? AND feature=? ORDER BY revision DESC LIMIT 1""",
        (tenant_id, feature.value),
    ).fetchone()


def _state(feature, row):
    override = bool(row["enabled"]) if row and row["enabled"] is not None else None
    return {"feature": feature.value, "revision": row["revision"] if row else 0,
            "override": override,
            "effective": False if _emergency_disabled() else DEFAULTS[feature] if override is None else override}


def enabled_for(*, tenant_id, feature, connection):
    if _emergency_disabled():
        return False
    try:
        return _state(feature, _latest(connection, tenant_id, feature))["effective"]
    except sqlite3.Error:
        return False


def get_feature(*, principal, feature, request_id, source_ip):
    if "tenant:manage" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    try:
        with get_database_backend().transaction() as connection:
            return _state(feature, _latest(connection, principal.tenant_id, feature))
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Feature configuration unavailable") from exc


def set_feature(*, principal, feature, enabled, revision, reason, request_id, source_ip):
    if "tenant:manage" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    tenant = principal.tenant_id
    try:
        with get_database_backend().transaction() as connection:
            previous = _state(feature, _latest(connection, tenant, feature))
            if previous["revision"] != revision:
                raise EventServiceError(409, "Feature revision has changed")
            next_revision = revision + 1
            row = {"revision": next_revision, "enabled": None if enabled is None else int(enabled)}
            change = connection.execute(
                """INSERT INTO tenant_feature_revisions
                   (tenant_id,feature,revision,enabled,changed_by,changed_at,reason)
                   VALUES(?,?,?,?,?,?,?) ON CONFLICT(tenant_id,feature,revision) DO NOTHING""",
                (tenant, feature.value, next_revision, row["enabled"], principal.user_id, utc_text(utc_now()), reason),
            )
            if change.rowcount != 1:
                raise EventServiceError(409, "Feature revision has changed")
            append_event_audit(
                connection, tenant_id=tenant, actor_type="user", actor_id=principal.user_id,
                action="feature.revised", resource_type="tenant_feature", resource_id=feature.value,
                request_id=request_id, source_ip=source_ip,
                reason=f"Revision {next_revision}, override {enabled}: {reason}",
            )
            return _state(feature, row)
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Feature configuration unavailable") from exc


def feature_history(*, principal, feature, limit, offset, request_id, source_ip):
    if "tenant:manage" not in principal.permissions:
        raise EventServiceError(403, "Insufficient permission")
    try:
        with get_database_backend().transaction() as connection:
            rows = connection.execute(
                """SELECT revision,enabled,changed_by,changed_at,reason FROM tenant_feature_revisions
                   WHERE tenant_id=? AND feature=? ORDER BY revision DESC LIMIT ? OFFSET ?""",
                (principal.tenant_id, feature.value, limit, offset),
            ).fetchall()
            history = [dict(row) for row in rows]
            for change in history:
                if change["enabled"] is not None:
                    change["enabled"] = bool(change["enabled"])
            return history
    except sqlite3.Error as exc:
        raise EventServiceError(503, "Feature configuration unavailable") from exc

import hashlib
import uuid


def deterministic_audit_id(namespace, *parts):
    """Build a stable tenant-local audit ID for idempotent domain actions."""
    material = "\x00".join([namespace, *(str(part) for part in parts)])
    return "aud_" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def append_event_audit(connection, *, tenant_id, actor_type, actor_id, action,
                       resource_type, resource_id=None, request_id=None,
                       source_ip=None, outcome="success", reason=None, audit_id=None):
    """Write a bounded, content-free event-plane audit record."""
    connection.execute(
        """INSERT OR IGNORE INTO audit_events
           (tenant_id,id,actor_type,actor_id,action,resource_type,resource_id,
            request_id,source_ip,outcome,reason)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (tenant_id, audit_id or "aud_" + uuid.uuid4().hex, actor_type, actor_id, action,
         resource_type, resource_id, request_id, source_ip, outcome, reason),
    )
